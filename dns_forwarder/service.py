"""Core DNS forwarding service.

Single event loop hosts three things:

* a UDP datagram endpoint that receives client queries;
* one attempt task per in-flight query, talking to the upstream selected by
  the current rule set;
* the FastAPI app (see :mod:`dns_forwarder.api`) that mutates the rule set
  and the NAT64 prefix.

Rule changes are applied synchronously by the API call and immediately:

1. cache entries whose name now points at a *different* upstream are evicted
   (entries whose upstream did not change keep their original expiry);
2. every in-flight query whose name changed upstream has its current attempt
   cancelled (the socket is closed, so a late reply from the old upstream can
   never reach the client) and a fresh attempt is sent to the new upstream.

NAT64 / AAAA synthesis (the collector only dials IPv6; IPv4-only instruments
are reached through an existing NAT64 gateway):

* A and AAAA queries are accepted; other qtypes get REFUSED.
* Native AAAA answers and NXDOMAIN are returned (and cached) verbatim.
* Only an empty NOERROR answer whose authority section carries an SOA
  (NODATA) triggers synthesis: the forwarder re-asks the same name for A
  records and maps each IPv4 address into the configured NAT64 /96 prefix.
* The synthesized TTL is the shorter *remaining* validity of the A reply and
  the NODATA basis; if the basis has already expired, or the supplementary
  query fails, the client gets SERVFAIL. An empty NOERROR supplementary
  answer makes the forwarder return the still-valid original NODATA.
* The NAT64 prefix is applied at serve time, never stored: prefix updates
  via the API take effect immediately for cache hits and in-flight queries,
  while still-valid upstream replies are reused with their TTLs ticking.
* If the rules move the name to another upstream while the supplementary A
  query is outstanding, the NODATA basis is dropped and the AAAA query is
  re-issued against the new upstream.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import random
import time
from contextlib import suppress
from dataclasses import dataclass

from dnslib import AAAA, DNSHeader, DNSQuestion, DNSRecord, EDNS0, QTYPE, RCODE, RR

from .cache import KIND_NODATA, KIND_RAW, KIND_SYNTH, CacheEntry, DNSCache
from .inflight import InflightQuery, InflightRegistry
from .rules import RuleDiff, RuleStore

log = logging.getLogger("dns_forwarder")

DEFAULT_NAT64_PREFIX = "64:ff9b::/96"


@dataclass
class Stats:
    queries_total: int = 0
    cache_hits: int = 0
    upstream_queries: int = 0
    redispatch_on_rule_change: int = 0
    attempts_cancelled: int = 0
    stale_replies_discarded: int = 0
    servfail_responses: int = 0
    upstream_timeouts: int = 0
    synth_answers: int = 0
    supplement_a_queries: int = 0
    supplement_failures: int = 0
    nodata_passthrough: int = 0
    prefix_updates: int = 0


class _OneShotUDP(asyncio.DatagramProtocol):
    """UDP protocol that resolves a future with the first received datagram."""

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop
        self.reply: asyncio.Future[bytes] = loop.create_future()
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        if not self.reply.done():
            self.reply.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.reply.done():
            self.reply.set_exception(exc)


class DNSForwarder:
    def __init__(
        self,
        rules: RuleStore,
        *,
        upstream_timeout: float = 2.0,
        nat64_prefix: str = DEFAULT_NAT64_PREFIX,
    ) -> None:
        self.rules = rules
        self.cache = DNSCache()
        self.inflight = InflightRegistry()
        self.upstream_timeout = upstream_timeout
        self.stats = Stats()
        self._nat64_base = self._parse_prefix(nat64_prefix)
        self._nat64_text = str(self._nat64_base)
        self._transport: asyncio.DatagramTransport | None = None

    # -------------------------------------------------------------- NAT64
    @staticmethod
    def _parse_prefix(prefix: str) -> ipaddress.IPv6Network:
        net = ipaddress.IPv6Network(prefix, strict=False)
        if net.prefixlen != 96:
            raise ValueError(f"NAT64 prefix must be a /96, got {prefix!r}")
        return net

    @property
    def nat64_prefix(self) -> str:
        return self._nat64_text

    def set_nat64_prefix(self, prefix: str) -> str:
        """Swap the synthesis prefix. Takes effect immediately: cached synth
        entries keep their IPv4 ingredients and are served with the new
        prefix, in-flight queries read the prefix when they synthesize, and
        verbatim (raw) cache entries are untouched."""
        net = self._parse_prefix(prefix)
        self._nat64_base = net
        self._nat64_text = str(net)
        self.stats.prefix_updates += 1
        log.info("NAT64 synthesis prefix updated to %s", net)
        return self._nat64_text

    def _synthesize_v6(self, ipv4: str) -> str:
        base = int(self._nat64_base.network_address)
        return str(ipaddress.IPv6Address(base | int(ipaddress.IPv4Address(ipv4))))

    # ------------------------------------------------------------------ UDP
    def connection_made(self, transport: asyncio.DatagramTransport) -> None:
        self._transport = transport
        log.info("UDP listener ready on %s", transport.get_extra_info("sockname"))

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        asyncio.ensure_future(self.handle_query(data, addr))

    def error_received(self, exc: Exception) -> None:
        log.warning("UDP listener error: %r", exc)

    def connection_lost(self, exc: Exception | None) -> None:
        if exc is not None:
            log.warning("UDP listener connection lost: %r", exc)

    def _send(self, packet: bytes, addr: tuple[str, int]) -> None:
        if self._transport is not None:
            self._transport.sendto(packet, addr)

    # ------------------------------------------------------------- handling
    async def handle_query(self, data: bytes, addr: tuple[str, int]) -> None:
        self.stats.queries_total += 1
        try:
            request = DNSRecord.parse(data)
        except Exception:
            log.info("unparseable datagram from %s (%d bytes)", addr, len(data))
            return
        if not request.questions:
            self._send_error(request, RCODE.FORMERR, addr)
            return

        question = request.questions[0]
        qname = str(question.qname).lower()
        qtype = getattr(question.qtype, "qtype", question.qtype)

        if qtype not in (QTYPE.A, QTYPE.AAAA):
            # The service contract is A and AAAA queries; answer explicitly.
            self._send_error(request, RCODE.REFUSED, addr)
            return

        matcher = self.rules.matcher()
        basis: CacheEntry | None = None
        cached = self.cache.get(qname, qtype)
        if cached is not None:
            if cached.kind == KIND_RAW:
                # Verbatim upstream reply (positive A/AAAA, NXDOMAIN): reused
                # directly, TTL keeps counting down.
                self.stats.cache_hits += 1
                self._send_cached(cached, request.header.id, addr)
                log.debug("cache hit %s %s (%s)", qname, QTYPE[qtype], cached.upstream)
                return
            if cached.kind == KIND_SYNTH:
                # Synthesis ingredients: apply the *current* NAT64 prefix.
                self.stats.cache_hits += 1
                remaining = max(0, int(cached.remaining(time.monotonic())))
                self.stats.synth_answers += 1
                self._send_synth(cached.addresses, remaining, request, addr)
                log.debug("cache hit %s AAAA (synth via %s)", qname, cached.upstream)
                return
            # KIND_NODATA: a still-valid empty AAAA answer. It only authorizes
            # synthesis, so fall through and run the supplementary A query
            # with this entry as the basis.
            basis = cached

        query = self.inflight.add(
            qname=qname,
            qtype=qtype,
            packet=request.pack(),
            client_addr=addr,
            rule_version=self.rules.version,
            upstream=matcher.match(qname),
        )
        query.basis = basis
        query.loop_task = asyncio.ensure_future(self._attempt_loop(query, request))

    # ------------------------------------------------------ per-query loop
    async def _attempt_loop(self, query: InflightQuery, request: DNSRecord) -> None:
        try:
            while True:
                matcher = self.rules.matcher()
                upstream = matcher.match(query.qname)
                query.upstream = upstream
                query.rule_version = self.rules.version
                basis = query.basis

                if query.qtype == QTYPE.AAAA and basis is not None:
                    if basis.upstream != upstream:
                        # The rules moved this name to another upstream before
                        # or during the supplementary A query: the NODATA came
                        # from the old upstream, so re-ask AAAA at the new one.
                        log.debug("query#%d basis upstream %s moved to %s; re-querying AAAA",
                                  query.id, basis.upstream, upstream)
                        query.basis = None
                        continue
                    done = await self._supplement_phase(query, request, basis, upstream)
                    if done:
                        return
                    # Rule change cancelled the attempt: re-evaluate.
                    continue

                # ---- phase 1: ask the upstream for the original qtype ----
                query.phase = "query"
                query.attempts += 1
                self.stats.upstream_queries += 1
                log.debug("query#%d %s -> attempt %d via %s",
                          query.id, query.qname, query.attempts, upstream)

                query.attempt_task = asyncio.ensure_future(
                    self._single_attempt(query, upstream, query.packet)
                )
                try:
                    reply = await query.attempt_task
                except asyncio.CancelledError:
                    # The whole query task is being shut down -> stop.
                    if asyncio.current_task().cancelling() > 0:
                        raise
                    # Otherwise a rule change cancelled just this attempt.
                    # Re-evaluate and immediately re-dispatch to the new
                    # upstream.
                    log.debug("query#%d attempt cancelled by rule change", query.id)
                    continue

                if reply is None:
                    # Timeout or socket failure -> SERVFAIL, stop retrying.
                    self.stats.servfail_responses += 1
                    self._send_error(request, RCODE.SERVFAIL, query.client_addr)
                    return

                # Defence in depth: even if the reply arrived just before the
                # cancel landed, make sure the upstream that answered is still
                # the one the current rules select. Otherwise drop it and
                # re-dispatch; this is the "late reply from the old upstream"
                # path.
                current = self.rules.matcher()
                if current.match(query.qname) != upstream:
                    self.stats.stale_replies_discarded += 1
                    log.debug("query#%d stale reply from %s discarded",
                              query.id, upstream)
                    continue

                if query.qtype == QTYPE.AAAA and self._is_synthesis_trigger(reply):
                    # Empty NOERROR + SOA: cache the NODATA and use it as the
                    # basis for the supplementary A query. A reply that cannot
                    # be cached has no validity budget -> already expired.
                    entry = self.cache.store(reply, upstream)
                    if entry is None or entry.kind != KIND_NODATA:
                        self.stats.servfail_responses += 1
                        self._send_error(request, RCODE.SERVFAIL, query.client_addr)
                        return
                    query.basis = entry
                    continue

                self._finalize_reply(query, request, reply, upstream)
                return
        finally:
            self.inflight.remove(query.id)

    async def _supplement_phase(
        self,
        query: InflightQuery,
        request: DNSRecord,
        basis: CacheEntry,
        upstream: str,
    ) -> bool:
        """Resolve same-name A records to synthesize AAAA from ``basis``.

        Returns True when the client query was answered (or definitively
        failed); False when a rule change cancelled the attempt and the loop
        must re-evaluate.
        """
        query.phase = "supplement-a"
        now = time.monotonic()

        # Fast path: a still-valid positive A answer is already cached.
        a_entry = self.cache.get(query.qname, QTYPE.A, now)
        if a_entry is not None and a_entry.kind == KIND_RAW and not a_entry.negative:
            addresses = self._a_addresses(a_entry)
            if addresses:
                self._finalize_synth(query, request, basis, addresses,
                                     a_entry.remaining(now), upstream, now)
                return True

        query.attempts += 1
        self.stats.upstream_queries += 1
        self.stats.supplement_a_queries += 1
        packet = self._build_supplement_packet(query.qname)
        log.debug("query#%d %s -> supplementary A attempt via %s",
                  query.id, query.qname, upstream)
        query.attempt_task = asyncio.ensure_future(
            self._single_attempt(query, upstream, packet)
        )
        try:
            reply = await query.attempt_task
        except asyncio.CancelledError:
            if asyncio.current_task().cancelling() > 0:
                raise
            log.debug("query#%d supplementary A attempt cancelled by rule change",
                      query.id)
            return False

        # If the name moved to another upstream while the supplementary query
        # was outstanding, the reply (and the basis) came from the old one:
        # drop both and re-query AAAA at the new upstream.
        current = self.rules.matcher()
        if current.match(query.qname) != upstream:
            self.stats.stale_replies_discarded += 1
            log.debug("query#%d stale supplementary reply from %s discarded",
                      query.id, upstream)
            query.basis = None
            return False

        if reply is None:
            # Supplementary query failed (timeout / I/O error).
            self.stats.supplement_failures += 1
            self.stats.servfail_responses += 1
            self._send_error(request, RCODE.SERVFAIL, query.client_addr)
            return True

        rcode = reply.header.rcode
        if rcode == RCODE.NOERROR:
            addresses = tuple(
                str(rr.rdata) for rr in reply.rr
                if getattr(rr.rtype, "rtype", rr.rtype) == QTYPE.A
            )
            if addresses:
                # Cache the positive A reply for direct A queries, then
                # synthesize with the shorter remaining validity of the two.
                self.cache.store(reply, upstream)
                a_ttl = min(int(rr.ttl) for rr in reply.rr)
                self._finalize_synth(query, request, basis, addresses,
                                     float(a_ttl), upstream, time.monotonic())
                return True
            # Empty NOERROR: no A records either -> return the still-valid
            # original empty AAAA answer (SERVFAIL if it already expired).
            now = time.monotonic()
            if not basis.alive(now):
                self.stats.supplement_failures += 1
                self.stats.servfail_responses += 1
                self._send_error(request, RCODE.SERVFAIL, query.client_addr)
                return True
            self.stats.nodata_passthrough += 1
            self._send_cached(basis, request.header.id, query.client_addr)
            return True

        # NXDOMAIN contradicts the NODATA basis; anything else is an upstream
        # failure. Both fail the synthesis.
        self.stats.supplement_failures += 1
        self.stats.servfail_responses += 1
        self._send_error(request, RCODE.SERVFAIL, query.client_addr)
        return True

    def _finalize_synth(
        self,
        query: InflightQuery,
        request: DNSRecord,
        basis: CacheEntry,
        addresses: tuple[str, ...],
        a_remaining: float,
        upstream: str,
        now: float,
    ) -> None:
        """Synthesize AAAA from A ``addresses`` bounded by the NODATA basis."""
        basis_remaining = basis.remaining(now)
        if basis_remaining <= 0:
            # The empty AAAA answer expired while the supplementary query was
            # outstanding -> SERVFAIL.
            self.stats.supplement_failures += 1
            self.stats.servfail_responses += 1
            self._send_error(request, RCODE.SERVFAIL, query.client_addr)
            return
        ttl = int(min(a_remaining, basis_remaining))
        if ttl > 0:
            self.cache.store_synth(query.qname, upstream, addresses, ttl, now)
        self.stats.synth_answers += 1
        self._send_synth(addresses, max(0, ttl), request, query.client_addr)

    @staticmethod
    def _a_addresses(a_entry: CacheEntry) -> tuple[str, ...]:
        if a_entry.raw is None:
            return ()
        try:
            record = DNSRecord.parse(a_entry.raw)
        except Exception:
            return ()
        return tuple(
            str(rr.rdata) for rr in record.rr
            if getattr(rr.rtype, "rtype", rr.rtype) == QTYPE.A
        )

    @staticmethod
    def _is_synthesis_trigger(reply: DNSRecord) -> bool:
        """Empty NOERROR with an SOA in the authority section (NODATA)."""
        if reply.header.rcode != RCODE.NOERROR or reply.rr:
            return False
        return DNSCache._find_soa(reply) is not None

    @staticmethod
    def _build_supplement_packet(qname: str) -> bytes:
        record = DNSRecord(
            DNSHeader(id=random.getrandbits(16), rd=1),
            q=DNSQuestion(qname, QTYPE.A),
        )
        return record.pack()

    async def _single_attempt(
        self, query: InflightQuery, upstream: str, packet: bytes
    ) -> DNSRecord | None:
        host, _, port_s = upstream.rpartition(":")
        port = int(port_s)
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        loop = asyncio.get_running_loop()
        protocol = _OneShotUDP(loop)
        # Retrieve any post-close exception (e.g. ICMP port unreachable) so the
        # garbage collector does not log an unretrieved future exception.
        protocol.reply.add_done_callback(lambda f: f.exception())
        try:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: protocol,
                remote_addr=(host, port),
            )
        except OSError as exc:
            log.warning("query#%d socket error for %s: %r", query.id, upstream, exc)
            return None
        try:
            transport.sendto(packet)
            # One socket per attempt: when the attempt is cancelled the
            # socket closes and any late datagram is dropped by the kernel.
            try:
                data = await asyncio.wait_for(protocol.reply, timeout=self.upstream_timeout)
            except asyncio.TimeoutError:
                self.stats.upstream_timeouts += 1
                log.warning("query#%d timeout waiting on %s", query.id, upstream)
                return None
            except Exception as exc:  # OSError, ICMP errors, ...
                log.warning("query#%d upstream I/O error %s: %r", query.id, upstream, exc)
                return None

            try:
                reply = DNSRecord.parse(data)
            except Exception:
                log.warning("query#%d unparseable reply from %s", query.id, upstream)
                return None
            if not reply.questions or str(reply.questions[0].qname).lower() != query.qname:
                log.warning("query#%d reply question mismatch from %s", query.id, upstream)
                return None
            return reply
        finally:
            transport.close()

    def _finalize_reply(
        self,
        query: InflightQuery,
        request: DNSRecord,
        reply: DNSRecord,
        upstream: str,
    ) -> None:
        entry = self.cache.store(reply, upstream)
        if entry is not None:
            self._send_cached(entry, request.header.id, query.client_addr)
        else:
            reply.header.id = request.header.id
            self._send(reply.pack(), query.client_addr)

    # ------------------------------------------------------------ responses
    def _send_cached(self, entry: CacheEntry, query_id: int, addr: tuple[str, int]) -> None:
        record = DNSRecord.parse(entry.raw)
        elapsed = time.monotonic() - entry.stored_at
        for section in (record.rr, record.auth, record.ar):
            for rr in section:
                # EDNS OPT records carry extended rcode/version in the TTL
                # field and must not be rewritten.
                if isinstance(rr.rdata, EDNS0):
                    continue
                rr.ttl = max(0, int(rr.ttl - elapsed))
        record.header.id = query_id
        self._send(record.pack(), addr)

    def _send_synth(
        self,
        addresses: tuple[str, ...],
        ttl: int,
        request: DNSRecord,
        addr: tuple[str, int],
    ) -> None:
        """Build and send a synthesized AAAA answer with the current prefix."""
        reply = request.reply()
        for ipv4 in addresses:
            reply.add_answer(RR(
                request.q.qname, QTYPE.AAAA,
                rdata=AAAA(self._synthesize_v6(ipv4)), ttl=max(0, int(ttl)),
            ))
        self._send(reply.pack(), addr)

    def _send_error(self, request: DNSRecord, rcode: int, addr: tuple[str, int]) -> None:
        reply = request.reply()
        reply.header.rcode = rcode
        self._send(reply.pack(), addr)

    # --------------------------------------------------------- rule changes
    def apply_diff(self, diff: RuleDiff) -> dict:
        """Apply a rule diff: evict moved cache entries, redispatch inflight.

        Runs entirely inside the rule store lock, so the HTTP call returns
        only once the new rules are live. It never waits on upstream answers.
        """
        before = self.cache.snapshot_upstreams()
        evicted = self.cache.invalidate_moved(before, diff.new.match)

        redispatched = 0
        for query in self.inflight.all():
            new_upstream = diff.new.match(query.qname)
            if new_upstream != query.upstream:
                query.upstream = new_upstream
                query.rule_version = diff.version
                if query.attempt_task is not None and not query.attempt_task.done():
                    query.attempt_task.cancel()
                    self.stats.attempts_cancelled += 1
                redispatched += 1
                self.stats.redispatch_on_rule_change += 1
        log.info(
            "rule v%d applied: %d cache entries evicted, %d in-flight redispatched",
            diff.version, evicted, redispatched,
        )
        return {"version": diff.version, "cache_evicted": evicted,
                "inflight_redispatched": redispatched}

    async def shutdown(self) -> None:
        for query in self.inflight.all():
            if query.loop_task is not None:
                query.loop_task.cancel()
            if query.attempt_task is not None:
                query.attempt_task.cancel()
        for query in self.inflight.all():
            for task in (query.loop_task, query.attempt_task):
                if task is not None:
                    with suppress(asyncio.CancelledError):
                        await task
        if self._transport is not None:
            self._transport.close()
