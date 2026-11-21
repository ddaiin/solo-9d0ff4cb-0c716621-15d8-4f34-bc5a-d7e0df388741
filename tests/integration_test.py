#!/usr/bin/env python3
"""End-to-end integration test for the DNS forwarding lab.

Spins up the real processes locally (no Docker required): two configurable
mock upstreams and the forwarder, then drives them over UDP and through the
HTTP rule API. Run with the project venv:

    .venv/bin/python tests/integration_test.py
"""
from __future__ import annotations

import ipaddress
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from dnslib import DNSRecord, QTYPE, RCODE

ROOT = Path(__file__).resolve().parents[1]

# High ports so the suite can run unprivileged outside Docker.
DNS_PORT = 15300
HTTP_PORT = 18080
A_DNS, A_HTTP = 15301, 18090
B_DNS, B_HTTP = 15302, 18091
BLACKHOLE = "127.0.0.1:1"
UPSTREAM_TIMEOUT = 1.5

PASSED: list[str] = []
FAILED: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        PASSED.append(name)
        print(f"  PASS  {name}")
    else:
        FAILED.append(f"{name} {detail}")
        print(f"  FAIL  {name} {detail}")


# -------------------------------------------------------------------- helpers
def dns_query(qname: str, qtype: str = "A", server: str = "127.0.0.1",
              port: int = DNS_PORT, timeout: float = 4.0) -> DNSRecord:
    query = DNSRecord.question(qname, qtype=qtype)
    packet = query.pack()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (server, port))
        data, _ = sock.recvfrom(65535)
    finally:
        sock.close()
    return DNSRecord.parse(data)


def http(method: str, url: str, body: dict | None = None,
         expect_error: bool = False) -> tuple[int, dict | str]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            payload = resp.read()
            ctype = resp.headers.get_content_type()
            if ctype == "application/json":
                return resp.status, json.loads(payload) if payload else {}
            return resp.status, payload.decode(errors="replace")
    except urllib.error.HTTPError as exc:
        if not expect_error:
            raise
        payload = exc.read().decode()
        try:
            return exc.code, json.loads(payload)
        except json.JSONDecodeError:
            return exc.code, payload


def wait_http(url: str, timeout: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                if resp.status == 200:
                    return True
        except OSError:
            time.sleep(0.2)
    return False


def rules_get() -> dict:
    _, body = http("GET", f"http://127.0.0.1:{HTTP_PORT}/rules")
    return body


def rules_replace(default: str, rules: list[dict]) -> dict:
    _, body = http("PUT", f"http://127.0.0.1:{HTTP_PORT}/rules",
                   {"default_upstream": default, "rules": rules})
    return body


def stats() -> dict:
    _, body = http("GET", f"http://127.0.0.1:{HTTP_PORT}/stats")
    return body


def upstream_counters(port: int) -> dict:
    _, body = http("GET", f"http://127.0.0.1:{port}/counters")
    return body


def set_delay(port: int, qnames: dict[str, float], default: float | None = None) -> None:
    body: dict = {"qnames": qnames}
    if default is not None:
        body["default"] = default
    http("POST", f"http://127.0.0.1:{port}/delay", body)


def answer_addresses(reply: DNSRecord) -> list[str]:
    return [str(rr.rdata) for rr in reply.rr
            if getattr(rr.rtype, "qtype", rr.rtype) == QTYPE.A]


def aaaa_addresses(reply: DNSRecord) -> list[str]:
    return [str(rr.rdata) for rr in reply.rr
            if getattr(rr.rtype, "qtype", rr.rtype) == QTYPE.AAAA]


def aaaa_answer_ttl(reply: DNSRecord) -> int:
    ttls = [int(rr.ttl) for rr in reply.rr
            if getattr(rr.rtype, "qtype", rr.rtype) == QTYPE.AAAA]
    return min(ttls) if ttls else -1


def synth_addr(prefix: str, ipv4: str) -> str:
    """Expected synthesized AAAA: NAT64 /96 prefix with the IPv4 in low bits."""
    base = int(ipaddress.IPv6Network(prefix).network_address)
    return str(ipaddress.IPv6Address(base | int(ipaddress.IPv4Address(ipv4))))


def nat64_get() -> dict:
    _, body = http("GET", f"http://127.0.0.1:{HTTP_PORT}/nat64")
    return body


def nat64_put(prefix: str) -> tuple[int, dict]:
    return http("PUT", f"http://127.0.0.1:{HTTP_PORT}/nat64", {"prefix": prefix})


def qtype_counters(port: int) -> dict:
    return upstream_counters(port).get("by_name_qtype", {})


def wait_inflight(qname: str, phase: str | None = None,
                  timeout: float = 3.0) -> dict | None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        _, inflight = http("GET", f"http://127.0.0.1:{HTTP_PORT}/inflight")
        for q in inflight:
            if q["qname"] == qname and (phase is None or q["phase"] == phase):
                return q
        time.sleep(0.05)
    return None


def min_answer_ttl(reply: DNSRecord) -> int:
    ttls = [int(rr.ttl) for rr in reply.rr
            if getattr(rr.rtype, "qtype", rr.rtype) == QTYPE.A]
    return min(ttls) if ttls else -1


# ----------------------------------------------------------------- processes
def start_processes() -> list[subprocess.Popen]:
    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    common = [sys.executable, "-m"]
    procs: list[subprocess.Popen] = []

    procs.append(subprocess.Popen(
        common + ["mock_upstream.server"],
        cwd=ROOT, env={**env,
                       "UPSTREAM_ID": "upstream-a",
                       "DNS_LISTEN_PORT": str(A_DNS),
                       "HTTP_PORT": str(A_HTTP),
                       "ZONES_FILE": str(ROOT / "mock_upstream/zones-a.json")},
        stdout=open("/tmp/upstream-a.log", "w"),
        stderr=subprocess.STDOUT,
    ))
    procs.append(subprocess.Popen(
        common + ["mock_upstream.server"],
        cwd=ROOT, env={**env,
                       "UPSTREAM_ID": "upstream-b",
                       "DNS_LISTEN_PORT": str(B_DNS),
                       "HTTP_PORT": str(B_HTTP),
                       "ZONES_FILE": str(ROOT / "mock_upstream/zones-b.json")},
        stdout=open("/tmp/upstream-b.log", "w"),
        stderr=subprocess.STDOUT,
    ))
    procs.append(subprocess.Popen(
        common + ["dns_forwarder.main"],
        cwd=ROOT, env={**env,
                       "DNS_LISTEN_PORT": str(DNS_PORT),
                       "HTTP_PORT": str(HTTP_PORT),
                       "UPSTREAM_TIMEOUT": str(UPSTREAM_TIMEOUT),
                       "NAT64_PREFIX": "64:ff9b::/96",
                       "DEFAULT_UPSTREAM": f"127.0.0.1:{A_DNS}",
                       "RULES_FILE": str(ROOT / "config/initial-rules-local.json")},
        stdout=open("/tmp/forwarder.log", "w"),
        stderr=subprocess.STDOUT,
    ))
    return procs


def stop_processes(procs: list[subprocess.Popen]) -> None:
    for proc in procs:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
    deadline = time.monotonic() + 5
    for proc in procs:
        remaining = max(0.1, deadline - time.monotonic())
        try:
            proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            proc.kill()


# --------------------------------------------------------------------- tests
def test_basic_and_longest_suffix() -> None:
    print("\n[T1] forwarding + longest-suffix matching + docs")
    # initial-rules.json points lab.example.com at upstream A
    reply = dns_query("host1.lab.example.com.")
    check("A query answered NOERROR", reply.header.rcode == RCODE.NOERROR,
          f"rcode={reply.header.rcode}")
    check("answer comes from upstream A",
          answer_addresses(reply) == ["10.10.0.11"], str(answer_addresses(reply)))
    check("upstream A recorded one query",
          upstream_counters(A_HTTP)["by_name"].get("host1.lab.example.com.") == 1)
    check("upstream B received nothing",
          "host1.lab.example.com." not in upstream_counters(B_HTTP)["by_name"])

    # add a more specific suffix -> B must win for that name
    rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{A_DNS}"},
        {"suffix": "host1.lab.example.com", "upstream": f"127.0.0.1:{B_DNS}"},
    ])
    http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
    reply = dns_query("host1.lab.example.com.")
    check("longest suffix wins (host1 -> B)",
          answer_addresses(reply) == ["10.20.0.11"], str(answer_addresses(reply)))
    reply = dns_query("host2.lab.example.com.")
    check("shorter suffix still applies (host2 -> A)",
          answer_addresses(reply) == ["10.10.0.12"], str(answer_addresses(reply)))

    # unknown name falls through to the default upstream (A has no record -> NXDOMAIN)
    reply = dns_query("unknown.example.org.")
    check("no suffix match -> default upstream answers",
          reply.header.rcode == RCODE.NXDOMAIN, f"rcode={reply.header.rcode}")

    # OpenAPI docs are served
    code, _ = http("GET", f"http://127.0.0.1:{HTTP_PORT}/docs")
    check("GET /docs -> 200", code == 200, f"code={code}")
    code, body = http("GET", f"http://127.0.0.1:{HTTP_PORT}/openapi.json")
    check("openapi.json advertises rule endpoints",
          code == 200 and "/rules" in body["paths"])


def test_caching_policy() -> None:
    print("\n[T2] positive A caching, TTL countdown, negative caching")
    http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
    rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{A_DNS}"},
    ])

    reply1 = dns_query("host2.lab.example.com.")
    ttl_first = min_answer_ttl(reply1)
    before = upstream_counters(A_HTTP)["by_name"]["host2.lab.example.com."]
    time.sleep(1.1)
    reply2 = dns_query("host2.lab.example.com.")
    after = upstream_counters(A_HTTP)["by_name"]["host2.lab.example.com."]
    check("second query served from cache", before == after,
          f"before={before} after={after}")
    check("cached TTL counts down", min_answer_ttl(reply2) < ttl_first,
          f"{min_answer_ttl(reply2)} vs {ttl_first}")
    check("stats cache_hits increments", stats()["cache_hits"] >= 1)

    # NXDOMAIN with SOA is cached (negative TTL = min(SOA TTL, minimum)=20)
    reply = dns_query("gone.lab.example.com.")
    check("NXDOMAIN returned", reply.header.rcode == RCODE.NXDOMAIN)
    check("NXDOMAIN authority carries SOA",
          any(getattr(rr.rtype, "rtype", rr.rtype) == QTYPE.SOA for rr in reply.auth))
    before = upstream_counters(A_HTTP)["by_name"]["gone.lab.example.com."]
    dns_query("gone.lab.example.com.")
    after = upstream_counters(A_HTTP)["by_name"]["gone.lab.example.com."]
    check("NXDOMAIN-with-SOA is cached", before == after)
    _, cache = http("GET", f"http://127.0.0.1:{HTTP_PORT}/cache")
    check("cache view shows negative entry",
          any(e["qname"] == "gone.lab.example.com." and e["rcode"] == "NXDOMAIN"
              for e in cache))

    # NXDOMAIN without SOA must NOT be cached
    http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
    dns_query("no-soa.lab.example.com.")
    dns_query("no-soa.lab.example.com.")
    count = upstream_counters(A_HTTP)["by_name"]["no-soa.lab.example.com."]
    check("NXDOMAIN without SOA is not cached", count == 2, f"count={count}")

    # TTL expiry forces re-query (short.lab.example.com TTL=2)
    reply = dns_query("short.lab.example.com.")
    check("short-TTL answer ok", reply.header.rcode == RCODE.NOERROR)
    before = upstream_counters(A_HTTP)["by_name"]["short.lab.example.com."]
    time.sleep(2.3)
    dns_query("short.lab.example.com.")
    after = upstream_counters(A_HTTP)["by_name"]["short.lab.example.com."]
    check("entry expires after its TTL", after == before + 1,
          f"before={before} after={after}")


def test_rule_change_invalidation() -> None:
    print("\n[T3] rule change: moved names evicted, unchanged names keep cache")
    rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "host2.lab.example.com", "upstream": f"127.0.0.1:{A_DNS}"},
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{A_DNS}"},
    ])
    http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")

    # populate cache for two names, capture TTL and time
    dns_query("host1.lab.example.com.")
    dns_query("host2.lab.example.com.")
    _, cache_before = http("GET", f"http://127.0.0.1:{HTTP_PORT}/cache")
    names = {e["qname"]: e for e in cache_before}
    check("both names cached first",
          "host1.lab.example.com." in names and "host2.lab.example.com." in names,
          json.dumps(cache_before))
    ttl_before = names["host1.lab.example.com."]["ttl_remaining"]
    time.sleep(1.0)

    # move only host2 (more specific suffix) to B; host1 stays on A
    effect = rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "host2.lab.example.com", "upstream": f"127.0.0.1:{B_DNS}"},
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{A_DNS}"},
    ])
    check("PUT /rules reports one eviction", effect["cache_evicted"] == 1,
          json.dumps(effect))
    _, cache_after = http("GET", f"http://127.0.0.1:{HTTP_PORT}/cache")
    names_after = {e["qname"]: e for e in cache_after}
    check("moved name evicted", "host2.lab.example.com." not in names_after)
    check("unchanged name retained", "host1.lab.example.com." in names_after)
    check("retained entry keeps its original expiry window",
          names_after["host1.lab.example.com."]["ttl_remaining"] <= ttl_before - 0.5,
          f"before={ttl_before} after={names_after['host1.lab.example.com.']['ttl_remaining']}")

    # moved name now answers from B without any old cache
    reply = dns_query("host2.lab.example.com.")
    check("moved name answers from new upstream B",
          answer_addresses(reply) == ["10.20.0.12"], str(answer_addresses(reply)))
    check("B received the query",
          upstream_counters(B_HTTP)["by_name"].get("host2.lab.example.com.") == 1)
    # unchanged name still hits old cache: A counters must not move
    a_before = upstream_counters(A_HTTP)["by_name"].get("host1.lab.example.com.", 0)
    dns_query("host1.lab.example.com.")
    a_after = upstream_counters(A_HTTP)["by_name"].get("host1.lab.example.com.", 0)
    check("unchanged name still hits original cache", a_before == a_after)


def test_inflight_redispatch() -> None:
    print("\n[T4] in-flight query redispatched, late old reply discarded")
    rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{A_DNS}"},
    ])
    http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
    http("POST", f"http://127.0.0.1:{A_HTTP}/counters/reset")
    http("POST", f"http://127.0.0.1:{B_HTTP}/counters/reset")
    # A will answer slowly; B answers immediately
    set_delay(A_HTTP, {"slow.lab.example.com.": 1.2})

    import threading
    result: dict = {}

    def issue() -> None:
        result["reply"] = dns_query("slow.lab.example.com.", timeout=5)

    worker = threading.Thread(target=issue)
    worker.start()
    time.sleep(0.4)  # let the forwarder send to A and park waiting
    _, inflight = http("GET", f"http://127.0.0.1:{HTTP_PORT}/inflight")
    check("query is in flight via A",
          any(q["qname"] == "slow.lab.example.com." and
              q["upstream"].endswith(str(A_DNS)) for q in inflight),
          json.dumps(inflight))

    effect = rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{B_DNS}"},
    ])
    check("rule change redispatches the in-flight query",
          effect["inflight_redispatched"] == 1 and effect["cache_evicted"] == 0,
          json.dumps(effect))
    check("cancellation counter incremented",
          stats()["attempts_cancelled"] >= 1)

    worker.join(timeout=5)
    check("client gets an answer after redispatch", "reply" in result)
    if "reply" in result:
        check("answer comes from B, not the slow A reply",
              answer_addresses(result["reply"]) == ["10.20.0.99"],
              str(answer_addresses(result["reply"])))

    # A's late reply was emitted into a closed attempt socket and cannot
    # reach the client; B served exactly one query for this name.
    time.sleep(1.2)
    check("A did emit its late reply (but it had to be dropped)",
          upstream_counters(A_HTTP)["replies_sent"] >= 1,
          json.dumps(upstream_counters(A_HTTP)))
    check("B served the redispatched query",
          upstream_counters(B_HTTP)["by_name"].get("slow.lab.example.com.") == 1,
          json.dumps(upstream_counters(B_HTTP)))
    check("no in-flight queries remain", len(stats() and http(
        "GET", f"http://127.0.0.1:{HTTP_PORT}/inflight")[1]) == 0)


def test_servfail_on_upstream_failure() -> None:
    print("\n[T5] unreachable / silent upstream -> SERVFAIL")
    # 5a) hard failure: nothing listens, the socket gets an immediate error
    rules_replace(BLACKHOLE, [
        {"suffix": "lab.example.com", "upstream": BLACKHOLE},
    ])
    http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
    start = time.monotonic()
    reply = dns_query("host1.lab.example.com.", timeout=UPSTREAM_TIMEOUT + 3)
    elapsed = time.monotonic() - start
    check("dead upstream yields SERVFAIL", reply.header.rcode == RCODE.SERVFAIL,
          f"rcode={reply.header.rcode}")
    check("hard failure returns fast, no busy retry", elapsed <= UPSTREAM_TIMEOUT,
          f"elapsed={elapsed:.2f}s")
    check("servfail counter incremented", stats()["servfail_responses"] >= 1)
    check("SERVFAIL is not cached",
          len(http("GET", f"http://127.0.0.1:{HTTP_PORT}/cache")[1]) == 0)

    # 5b) timeout: the upstream accepts the datagram but stays silent
    rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{A_DNS}"},
    ])
    http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
    set_delay(A_HTTP, {"silent.lab.example.com.": UPSTREAM_TIMEOUT + 3.0})
    start = time.monotonic()
    reply = dns_query("silent.lab.example.com.", timeout=UPSTREAM_TIMEOUT + 3)
    elapsed = time.monotonic() - start
    check("silent upstream yields SERVFAIL after the timeout",
          reply.header.rcode == RCODE.SERVFAIL, f"rcode={reply.header.rcode}")
    check("elapsed time is about one configured timeout",
          UPSTREAM_TIMEOUT - 0.2 <= elapsed <= UPSTREAM_TIMEOUT + 1.0,
          f"elapsed={elapsed:.2f}s")
    check("timeout counter incremented", stats()["upstream_timeouts"] >= 1)


def test_api_validation() -> None:
    print("\n[T6] API validation and single-rule endpoints")
    code, body = http("PUT", f"http://127.0.0.1:{HTTP_PORT}/rules",
                      {"default_upstream": "", "rules": []}, expect_error=True)
    check("empty default upstream rejected", code == 422, str(body)[:120])
    code, body = http("POST", f"http://127.0.0.1:{HTTP_PORT}/rules",
                      {"suffix": "lab.example.com", "upstream": "not a host:abc"},
                      expect_error=True)
    check("non-numeric port rejected", code == 422)
    code, _ = http("POST", f"http://127.0.0.1:{HTTP_PORT}/rules",
                   {"suffix": "newzone.example.com",
                    "upstream": f"127.0.0.1:{B_DNS}"})
    check("POST single rule -> 200", code == 200)
    current = rules_get()
    check("new rule visible", any(r["suffix"] == "newzone.example.com."
                                  for r in current["rules"]))
    code, _ = http("DELETE",
                   f"http://127.0.0.1:{HTTP_PORT}/rules/newzone.example.com")
    check("DELETE rule -> 200", code == 200)
    code, _ = http("DELETE",
                   f"http://127.0.0.1:{HTTP_PORT}/rules/newzone.example.com",
                   expect_error=True)
    check("DELETE missing rule -> 404", code == 404)


def test_interleaved_updates_and_queries() -> None:
    print("\n[T7] interleaved rule updates and DNS queries")
    rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{A_DNS}"},
    ])
    http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
    http("POST", f"http://127.0.0.1:{A_HTTP}/counters/reset")
    http("POST", f"http://127.0.0.1:{B_HTTP}/counters/reset")

    import threading
    stop = threading.Event()
    errors: list[str] = []

    def query_worker() -> None:
        names = ["host1.lab.example.com.", "host2.lab.example.com.",
                 "short.lab.example.com."]
        idx = 0
        while not stop.is_set():
            try:
                reply = dns_query(names[idx % len(names)], timeout=3)
                if reply.header.rcode not in (RCODE.NOERROR, RCODE.NXDOMAIN):
                    errors.append(f"unexpected rcode {reply.header.rcode}")
            except OSError as exc:
                errors.append(f"query error: {exc}")
            idx += 1

    def rule_worker() -> None:
        toggle = 0
        while not stop.is_set():
            upstream = f"127.0.0.1:{A_DNS}" if toggle % 2 == 0 else f"127.0.0.1:{B_DNS}"
            try:
                rules_replace(f"127.0.0.1:{A_DNS}", [
                    {"suffix": "lab.example.com", "upstream": upstream},
                ])
            except OSError as exc:
                errors.append(f"rule error: {exc}")
            toggle += 1
            time.sleep(0.05)

    qt = threading.Thread(target=query_worker)
    rt = threading.Thread(target=rule_worker)
    qt.start(); rt.start()
    time.sleep(6)
    stop.set()
    qt.join(timeout=5); rt.join(timeout=5)

    check("no query/rule errors during interleaving", not errors, str(errors[:3]))
    final = rules_get()
    final_up = final["rules"][0]["upstream"]
    http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
    reply = dns_query("host1.lab.example.com.")
    expected = "10.10.0.11" if final_up.endswith(str(A_DNS)) else "10.20.0.11"
    check("final rule set is consistently honoured",
          answer_addresses(reply) == [expected],
          f"rule={final_up} got={answer_addresses(reply)}")
    check("both upstreams were exercised",
          upstream_counters(A_HTTP)["queries_received"] > 0
          and upstream_counters(B_HTTP)["queries_received"] > 0)


def test_aaaa_and_synthesis() -> None:
    print("\n[T8] AAAA: native passthrough, NXDOMAIN direct, NAT64 synthesis")
    DEFAULT_PREFIX = "64:ff9b::/96"
    rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{A_DNS}"},
    ])
    http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
    http("POST", f"http://127.0.0.1:{A_HTTP}/counters/reset")
    http("POST", f"http://127.0.0.1:{B_HTTP}/counters/reset")
    nat64_put(DEFAULT_PREFIX)

    # Native AAAA is returned directly, no supplementary A query is issued.
    reply = dns_query("dual.lab.example.com.", qtype="AAAA")
    check("native AAAA answered NOERROR", reply.header.rcode == RCODE.NOERROR,
          f"rcode={reply.header.rcode}")
    check("native AAAA returned verbatim (not synthesized)",
          aaaa_addresses(reply) == ["2001:db8:10::21"], str(aaaa_addresses(reply)))
    counters = qtype_counters(A_HTTP)
    check("upstream saw exactly one AAAA query for dual",
          counters.get("dual.lab.example.com.|AAAA") == 1, json.dumps(counters))
    check("no supplementary A query for native AAAA",
          "dual.lab.example.com.|A" not in counters, json.dumps(counters))

    # NXDOMAIN is returned directly, again without a supplementary A query.
    reply = dns_query("gone.lab.example.com.", qtype="AAAA")
    check("AAAA NXDOMAIN returned directly",
          reply.header.rcode == RCODE.NXDOMAIN, f"rcode={reply.header.rcode}")
    check("NXDOMAIN authority carries SOA",
          any(getattr(rr.rtype, "rtype", rr.rtype) == QTYPE.SOA for rr in reply.auth))
    counters = qtype_counters(A_HTTP)
    check("no supplementary A query after NXDOMAIN",
          "gone.lab.example.com.|A" not in counters, json.dumps(counters))

    # A-only name: AAAA NODATA + SOA triggers synthesis from the A record.
    reply = dns_query("host1.lab.example.com.", qtype="AAAA")
    check("synthesized AAAA answered NOERROR", reply.header.rcode == RCODE.NOERROR)
    check("AAAA synthesized inside the NAT64 /96 prefix",
          aaaa_addresses(reply) == [synth_addr(DEFAULT_PREFIX, "10.10.0.11")],
          str(aaaa_addresses(reply)))
    counters = qtype_counters(A_HTTP)
    check("supplementary A query reached the upstream",
          counters.get("host1.lab.example.com.|A") == 1, json.dumps(counters))

    # TTL is the shorter remaining validity: host2 A TTL=45, negative TTL=30.
    reply = dns_query("host2.lab.example.com.", qtype="AAAA")
    ttl = aaaa_answer_ttl(reply)
    check("synthesized TTL is min(A ttl, negative ttl)",
          28 <= ttl <= 30, f"ttl={ttl}")

    # The synthesized answer is cached: a second query hits the cache.
    before = qtype_counters(A_HTTP).copy()
    time.sleep(1.1)
    reply2 = dns_query("host1.lab.example.com.", qtype="AAAA")
    after = qtype_counters(A_HTTP)
    check("synthesized answer served from cache",
          before.get("host1.lab.example.com.|AAAA") == after.get("host1.lab.example.com.|AAAA")
          and before.get("host1.lab.example.com.|A") == after.get("host1.lab.example.com.|A"),
          f"before={before} after={after}")
    check("cached synthesized TTL counts down",
          0 <= aaaa_answer_ttl(reply2) < 30, f"ttl={aaaa_answer_ttl(reply2)}")
    check("synthesis counter incremented", stats()["synth_answers"] >= 3,
          str(stats()["synth_answers"]))

    # Non-A/AAAA qtypes are still refused explicitly.
    reply = dns_query("host1.lab.example.com.", qtype="TXT")
    check("TXT query refused", reply.header.rcode == RCODE.REFUSED,
          f"rcode={reply.header.rcode}")


def test_supplement_edge_cases() -> None:
    print("\n[T9] supplementary A: empty NOERROR, failure, expired basis")
    rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{A_DNS}"},
    ])
    http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
    http("POST", f"http://127.0.0.1:{A_HTTP}/counters/reset")

    # Supplementary A returns empty NOERROR -> the still-valid original
    # AAAA NODATA is returned to the client.
    reply = dns_query("empty.lab.example.com.", qtype="AAAA")
    check("empty-NOERROR supplement returns original NODATA (NOERROR)",
          reply.header.rcode == RCODE.NOERROR, f"rcode={reply.header.rcode}")
    check("NODATA has no answers", len(reply.rr) == 0, f"answers={len(reply.rr)}")
    soa_ttl = next((int(rr.ttl) for rr in reply.auth
                    if getattr(rr.rtype, "rtype", rr.rtype) == QTYPE.SOA), -1)
    check("NODATA carries its SOA (record TTL 60, ticking)",
          55 <= soa_ttl <= 60, f"soa_ttl={soa_ttl}")
    _, cache = http("GET", f"http://127.0.0.1:{HTTP_PORT}/cache")
    nodata_entry = next((e for e in cache
                         if e["qname"] == "empty.lab.example.com."
                         and e["kind"] == "nodata"), None)
    check("NODATA cached with negative TTL min(SOA ttl, MINIMUM)=20",
          nodata_entry is not None
          and 18 <= nodata_entry["ttl_remaining"] <= 20,
          json.dumps(nodata_entry))
    counters = qtype_counters(A_HTTP)
    check("empty name caused one AAAA + one supplementary A upstream query",
          counters.get("empty.lab.example.com.|AAAA") == 1
          and counters.get("empty.lab.example.com.|A") == 1, json.dumps(counters))

    # The NODATA itself is cached: a second AAAA query only re-runs the
    # supplementary A query against the upstream.
    reply = dns_query("empty.lab.example.com.", qtype="AAAA")
    check("cached NODATA still returned after supplementary re-check",
          reply.header.rcode == RCODE.NOERROR and len(reply.rr) == 0)
    counters = qtype_counters(A_HTTP)
    check("second AAAA query did not re-ask upstream AAAA",
          counters.get("empty.lab.example.com.|AAAA") == 1, json.dumps(counters))
    check("second AAAA query re-ran the supplementary A",
          counters.get("empty.lab.example.com.|A") == 2, json.dumps(counters))
    check("nodata passthrough counter incremented",
          stats()["nodata_passthrough"] >= 2, str(stats()["nodata_passthrough"]))

    # Supplementary A query fails (upstream silent) -> SERVFAIL.
    set_delay(A_HTTP, {"slowa.lab.example.com.|A": UPSTREAM_TIMEOUT + 1.5})
    start = time.monotonic()
    reply = dns_query("slowa.lab.example.com.", qtype="AAAA",
                      timeout=UPSTREAM_TIMEOUT + 3)
    elapsed = time.monotonic() - start
    check("failed supplementary A yields SERVFAIL",
          reply.header.rcode == RCODE.SERVFAIL, f"rcode={reply.header.rcode}")
    check("SERVFAIL after about one upstream timeout",
          UPSTREAM_TIMEOUT - 0.2 <= elapsed <= UPSTREAM_TIMEOUT + 1.0,
          f"elapsed={elapsed:.2f}s")
    check("supplement failure counter incremented",
          stats()["supplement_failures"] >= 1, str(stats()["supplement_failures"]))

    # The empty AAAA answer expires while the supplementary A query is still
    # outstanding (negative TTL 1s, A reply delayed 1.3s) -> SERVFAIL.
    set_delay(A_HTTP, {"tinyttl.lab.example.com.|A": 1.3})
    reply = dns_query("tinyttl.lab.example.com.", qtype="AAAA", timeout=5)
    check("expired NODATA basis yields SERVFAIL",
          reply.header.rcode == RCODE.SERVFAIL, f"rcode={reply.header.rcode}")

    # The late A answer was cached; a fresh AAAA query re-asks AAAA upstream
    # and synthesizes from the cached A record (A-cache fast path).
    reply = dns_query("tinyttl.lab.example.com.", qtype="AAAA", timeout=5)
    check("follow-up AAAA synthesizes from the cached A record",
          aaaa_addresses(reply) == [synth_addr("64:ff9b::/96", "10.10.0.88")],
          f"rcode={reply.header.rcode} answers={aaaa_addresses(reply)}")


def test_nat64_prefix_update() -> None:
    print("\n[T10] NAT64 prefix update: cache hits and in-flight use new prefix")
    P1, P2, P3 = "64:ff9b::/96", "2001:db8:64::/96", "2001:db8:99::/96"
    rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{A_DNS}"},
    ])
    http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
    http("POST", f"http://127.0.0.1:{A_HTTP}/counters/reset")
    nat64_put(P1)

    body = nat64_get()
    check("GET /nat64 reports the configured prefix",
          body.get("prefix") == P1, json.dumps(body))

    # Populate the cache: one synthesized entry, one native AAAA entry.
    reply1 = dns_query("host2.lab.example.com.", qtype="AAAA")
    check("synthesized with the initial prefix",
          aaaa_addresses(reply1) == [synth_addr(P1, "10.10.0.12")],
          str(aaaa_addresses(reply1)))
    ttl1 = aaaa_answer_ttl(reply1)
    replyd = dns_query("dual.lab.example.com.", qtype="AAAA")
    ttld = aaaa_answer_ttl(replyd)
    time.sleep(1.0)

    # Switch the prefix via the API; invalid values are rejected.
    code, body = nat64_put(P2)
    check("PUT /nat64 -> 200 and reports the new prefix",
          code == 200 and body.get("prefix") == P2, f"code={code} {body}")
    code, _ = http("PUT", f"http://127.0.0.1:{HTTP_PORT}/nat64",
                   {"prefix": "10.0.0.0/96"}, expect_error=True)
    check("IPv4 prefix rejected", code == 422, f"code={code}")
    code, _ = http("PUT", f"http://127.0.0.1:{HTTP_PORT}/nat64",
                   {"prefix": "2001:db8::/64"}, expect_error=True)
    check("non-/96 prefix rejected", code == 422, f"code={code}")
    check("nat64 prefix visible in stats", stats()["nat64_prefix"] == P2)

    # Cache hits of synthesized answers use the NEW prefix, TTL keeps ticking.
    counters_before = qtype_counters(A_HTTP).copy()
    reply2 = dns_query("host2.lab.example.com.", qtype="AAAA")
    check("cached synthesis served with the new prefix",
          aaaa_addresses(reply2) == [synth_addr(P2, "10.10.0.12")],
          str(aaaa_addresses(reply2)))
    check("synthesized cache hit keeps counting down",
          0 <= aaaa_answer_ttl(reply2) < ttl1,
          f"{aaaa_answer_ttl(reply2)} vs {ttl1}")
    counters_after = qtype_counters(A_HTTP)
    check("prefix change did not flush the synthesis cache (no upstream re-query)",
          counters_before.get("host2.lab.example.com.|AAAA")
          == counters_after.get("host2.lab.example.com.|AAAA")
          and counters_before.get("host2.lab.example.com.|A")
          == counters_after.get("host2.lab.example.com.|A"),
          f"before={counters_before} after={counters_after}")

    # Still-valid native upstream replies are reused verbatim.
    replyd2 = dns_query("dual.lab.example.com.", qtype="AAAA")
    check("native AAAA cache hit unaffected by prefix change",
          aaaa_addresses(replyd2) == ["2001:db8:10::21"], str(aaaa_addresses(replyd2)))
    check("native AAAA TTL keeps counting down",
          0 <= aaaa_answer_ttl(replyd2) < ttld,
          f"{aaaa_answer_ttl(replyd2)} vs {ttld}")

    # An in-flight query that synthesizes after the update uses the new prefix.
    nat64_put(P1)
    set_delay(A_HTTP, {"inflight6.lab.example.com.|A": 0.9})

    import threading
    result: dict = {}

    def issue() -> None:
        result["reply"] = dns_query("inflight6.lab.example.com.", qtype="AAAA",
                                    timeout=5)

    worker = threading.Thread(target=issue)
    worker.start()
    inflight = wait_inflight("inflight6.lab.example.com.", phase="supplement-a")
    check("in-flight query parked in the supplementary A phase",
          inflight is not None, json.dumps(inflight))
    nat64_put(P3)
    worker.join(timeout=5)
    check("in-flight synthesis completed", "reply" in result)
    if "reply" in result:
        check("in-flight synthesis used the prefix active at serve time",
              aaaa_addresses(result["reply"]) == [synth_addr(P3, "10.10.0.55")],
              str(aaaa_addresses(result["reply"])))
    check("prefix update counter incremented", stats()["prefix_updates"] >= 3,
          str(stats()["prefix_updates"]))
    nat64_put(P1)


def test_supplement_reroute() -> None:
    print("\n[T11] rule change during supplementary A -> AAAA re-queried upstream")
    DEFAULT_PREFIX = "64:ff9b::/96"
    nat64_put(DEFAULT_PREFIX)
    rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{A_DNS}"},
    ])
    http("POST", f"http://127.0.0.1:{HTTP_PORT}/cache/flush")
    http("POST", f"http://127.0.0.1:{A_HTTP}/counters/reset")
    http("POST", f"http://127.0.0.1:{B_HTTP}/counters/reset")
    # Only the supplementary A reply from A is delayed; its AAAA NODATA is
    # immediate so the query reaches the supplement phase deterministically.
    set_delay(A_HTTP, {"reroute.lab.example.com.|A": 1.2})

    import threading
    result: dict = {}

    def issue() -> None:
        result["reply"] = dns_query("reroute.lab.example.com.", qtype="AAAA",
                                    timeout=6)

    worker = threading.Thread(target=issue)
    worker.start()
    inflight = wait_inflight("reroute.lab.example.com.", phase="supplement-a")
    check("query reached the supplementary A phase via A",
          inflight is not None and inflight["upstream"].endswith(str(A_DNS)),
          json.dumps(inflight))

    effect = rules_replace(f"127.0.0.1:{A_DNS}", [
        {"suffix": "lab.example.com", "upstream": f"127.0.0.1:{B_DNS}"},
    ])
    check("rule change redispatches the in-flight supplementary query",
          effect["inflight_redispatched"] == 1, json.dumps(effect))

    worker.join(timeout=6)
    check("client gets an answer after the reroute", "reply" in result)
    if "reply" in result:
        check("answer synthesized from the NEW upstream's A record",
              aaaa_addresses(result["reply"]) == [synth_addr(DEFAULT_PREFIX, "10.20.0.66")],
              str(aaaa_addresses(result.get("reply"))))
    counters_b = qtype_counters(B_HTTP)
    check("new upstream B re-queried AAAA then A",
          counters_b.get("reroute.lab.example.com.|AAAA") == 1
          and counters_b.get("reroute.lab.example.com.|A") == 1,
          json.dumps(counters_b))
    counters_a = qtype_counters(A_HTTP)
    check("old upstream A saw the original AAAA + the cancelled A",
          counters_a.get("reroute.lab.example.com.|AAAA") == 1
          and counters_a.get("reroute.lab.example.com.|A") == 1,
          json.dumps(counters_a))
    _, cache = http("GET", f"http://127.0.0.1:{HTTP_PORT}/cache")
    entry = next((e for e in cache if e["qname"] == "reroute.lab.example.com."
                  and e["qtype"] == "AAAA"), None)
    check("synthesis cache entry belongs to the new upstream",
          entry is not None and entry["kind"] == "synth"
          and entry["upstream"].endswith(str(B_DNS)), json.dumps(entry))

    # A's late supplementary reply is emitted into a closed attempt socket.
    time.sleep(1.4)
    check("old upstream emitted its late reply (had to be dropped)",
          upstream_counters(A_HTTP)["replies_sent"] >= 1,
          json.dumps(upstream_counters(A_HTTP)))
    _, inflight = http("GET", f"http://127.0.0.1:{HTTP_PORT}/inflight")
    check("no in-flight queries remain", len(inflight) == 0, json.dumps(inflight))


def main() -> int:
    procs = start_processes()
    try:
        healthy = all([
            wait_http(f"http://127.0.0.1:{A_HTTP}/health"),
            wait_http(f"http://127.0.0.1:{B_HTTP}/health"),
            wait_http(f"http://127.0.0.1:{HTTP_PORT}/health"),
        ])
        if not healthy:
            print("services failed to start; see /tmp/forwarder.log")
            return 2
        print("all three services healthy")
        test_basic_and_longest_suffix()
        test_caching_policy()
        test_rule_change_invalidation()
        test_inflight_redispatch()
        test_servfail_on_upstream_failure()
        test_api_validation()
        test_interleaved_updates_and_queries()
        test_aaaa_and_synthesis()
        test_supplement_edge_cases()
        test_nat64_prefix_update()
        test_supplement_reroute()
    finally:
        stop_processes(procs)

    print(f"\n=== {len(PASSED)} passed, {len(FAILED)} failed ===")
    for failure in FAILED:
        print(f"  - {failure}")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
