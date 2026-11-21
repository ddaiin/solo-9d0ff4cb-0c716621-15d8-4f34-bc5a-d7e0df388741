"""DNS answer cache keyed by (qname, qtype).

Caching policy (deliberately narrow, per the service specification):

* Positive ``A`` / ``AAAA`` answers (NOERROR with at least one answer record)
  are cached as ``raw`` entries for the minimum TTL found in the answer
  section. Native AAAA answers are served back verbatim on hits.
* Negative ``NXDOMAIN`` replies are cached as ``raw`` entries only when the
  authority section carries an SOA; per RFC 2308 the negative TTL is
  ``min(SOA record TTL, SOA MINIMUM field)``.
* Empty ``NOERROR`` answers to ``AAAA`` queries (NODATA) that carry an SOA are
  cached as ``nodata`` entries with the RFC 2308 negative TTL. They are the
  basis for NAT64 synthesis: a hit triggers a supplementary ``A`` query
  instead of being served directly.
* Synthesized ``AAAA`` answers are cached as ``synth`` entries that keep the
  IPv4 addresses returned by the supplementary ``A`` query — *not* the
  synthesized IPv6 bytes — so a NAT64 prefix change takes effect on cache
  hits without evicting anything. The entry TTL is the shorter remaining
  validity of the two ingredient replies, so it expires when the first
  ingredient would.
* Everything else (A NODATA, SOA-less NXDOMAIN, SERVFAIL, malformed, TTL 0)
  is not cached.

Each entry remembers the upstream that produced it. A rule change only evicts
entries whose upstream *changed*; entries still served by the same upstream
keep their original expiry.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from dnslib import DNSRecord, RCODE, RR, SOA
from dnslib.dns import QTYPE

KIND_RAW = "raw"        # verbatim upstream reply (positive A/AAAA, NXDOMAIN+SOA)
KIND_NODATA = "nodata"  # empty NOERROR+SOA for AAAA; basis for synthesis
KIND_SYNTH = "synth"    # synthesized AAAA ingredients (IPv4 addresses)


@dataclass
class CacheEntry:
    qname: str
    qtype: int
    upstream: str
    kind: str
    stored_at: float          # time.monotonic() reference
    ttl: int                  # effective caching TTL in seconds
    expires_at: float         # time.monotonic() deadline
    raw: bytes | None = None  # KIND_RAW / KIND_NODATA: original wire reply
    rcode: int = 0
    negative: bool = False
    # KIND_SYNTH: IPv4 addresses from the supplementary A reply. The NAT64
    # prefix is applied at serve time, never stored.
    addresses: tuple[str, ...] = field(default_factory=tuple)

    def alive(self, now: float) -> bool:
        return now < self.expires_at

    def remaining(self, now: float) -> float:
        return self.expires_at - now


class DNSCache:
    def __init__(self) -> None:
        self._entries: dict[tuple[str, int], CacheEntry] = {}

    @staticmethod
    def _key(record: DNSRecord) -> tuple[str, int]:
        q = record.questions[0]
        return str(q.qname).lower(), getattr(q.qtype, "qtype", q.qtype)

    def get(self, qname: str, qtype: int, now: float | None = None) -> CacheEntry | None:
        now = time.monotonic() if now is None else now
        entry = self._entries.get((qname.lower(), qtype))
        if entry is None:
            return None
        if not entry.alive(now):
            self._entries.pop((qname.lower(), qtype), None)
            return None
        return entry

    def store(self, reply: DNSRecord, upstream: str, now: float | None = None) -> CacheEntry | None:
        """Store a reply if it matches the caching policy; return the entry."""
        now = time.monotonic() if now is None else now
        if not reply.questions:
            return None
        qname, qtype = self._key(reply)
        rcode = reply.header.rcode
        ttl: int | None = None
        negative = False
        kind = KIND_RAW

        if rcode == RCODE.NOERROR and qtype in (QTYPE.A, QTYPE.AAAA) and reply.rr:
            ttl = min(int(rr.ttl) for rr in reply.rr)
        elif rcode == RCODE.NOERROR and qtype == QTYPE.AAAA and not reply.rr:
            # AAAA NODATA with SOA: cacheable (RFC 2308) and usable as the
            # basis for NAT64 synthesis.
            soa = self._find_soa(reply)
            if soa is None:
                return None
            ttl = self._negative_ttl(soa)
            negative = True
            kind = KIND_NODATA
        elif rcode == RCODE.NXDOMAIN:
            soa = self._find_soa(reply)
            if soa is None:
                return None
            ttl = self._negative_ttl(soa)
            negative = True
        else:
            return None

        if ttl <= 0:
            return None

        entry = CacheEntry(
            qname=qname,
            qtype=qtype,
            upstream=upstream,
            kind=kind,
            raw=reply.pack(),
            rcode=rcode,
            negative=negative,
            stored_at=now,
            ttl=ttl,
            expires_at=now + ttl,
        )
        self._entries[(qname, qtype)] = entry
        return entry

    def store_synth(
        self,
        qname: str,
        upstream: str,
        addresses: tuple[str, ...],
        ttl: int,
        now: float | None = None,
    ) -> CacheEntry:
        """Cache synthesis ingredients under (qname, AAAA).

        ``ttl`` is the shorter remaining validity of the A reply and the
        NODATA basis, so the entry expires together with the first ingredient.
        """
        now = time.monotonic() if now is None else now
        entry = CacheEntry(
            qname=qname.lower(),
            qtype=QTYPE.AAAA,
            upstream=upstream,
            kind=KIND_SYNTH,
            addresses=tuple(addresses),
            stored_at=now,
            ttl=ttl,
            expires_at=now + ttl,
        )
        self._entries[(entry.qname, QTYPE.AAAA)] = entry
        return entry

    @staticmethod
    def _negative_ttl(soa: RR) -> int:
        minimum = int(soa.rdata.times[-1])
        return min(int(soa.ttl), minimum)

    @staticmethod
    def _find_soa(reply: DNSRecord) -> RR | None:
        for rr in reply.auth:
            if getattr(rr.rtype, "rtype", rr.rtype) == QTYPE.SOA or isinstance(rr.rdata, SOA):
                return rr
        return None

    def invalidate_moved(self, old_upstream: dict[tuple[str, int], str], new_match) -> int:
        """Evict entries whose matched upstream differs under the new rules.

        ``old_upstream`` maps each cached key to the upstream that produced it
        (i.e. the old match). ``new_match`` is a callable qname -> upstream key.
        """
        removed = 0
        for key in list(self._entries):
            qname, _qtype = key
            if old_upstream.get(key) != new_match(qname):
                self._entries.pop(key, None)
                removed += 1
        return removed

    def snapshot_upstreams(self) -> dict[tuple[str, int], str]:
        return {key: entry.upstream for key, entry in self._entries.items()}

    def flush(self) -> int:
        count = len(self._entries)
        self._entries.clear()
        return count

    def entries(self) -> list[CacheEntry]:
        now = time.monotonic()
        return [e for e in self._entries.values() if e.alive(now)]

    def __len__(self) -> int:
        now = time.monotonic()
        return sum(1 for e in self._entries.values() if e.alive(now))
