import dnslib
import time

from handler.CacheHandler import CacheHandler, CacheKey
from handler.AbstractDNSHandler import AbstractDNSHandler

CLIENT = ("127.0.0.1", 12345)


def make_response(request, ttl=60):
    response = request.reply()
    response.add_answer(dnslib.RR(request.q.qname, rdata=dnslib.A("1.2.3.4"), ttl=ttl))
    return response


def test_cache_handles_request_without_dnssec():
    """Tests that requests without DNSSEC use a non-DNSSEC key and return the cached answer."""
    request = dnslib.DNSRecord.question("example.com")
    response = make_response(request)
    handler = CacheHandler()
    handler._on_response(request, response)

    assert handler._can_handle(request)
    assert handler._handle_request(request, CLIENT).rr[0].rdata == response.rr[0].rdata


def test_cache_uses_dnssec_do_bit():
    """Tests that DO-enabled requests use a DNSSEC key and return the cached answer on a hit."""
    request = dnslib.DNSRecord.question("example.com")
    request.add_ar(dnslib.EDNS0(flags="do"))
    response = make_response(request)
    handler = CacheHandler()
    handler._on_response(request, response)

    cache_key = CacheKey("example.com", request.q.qtype, request.q.qclass, True)
    assert handler.cache[cache_key].response.rr[0].rdata == response.rr[0].rdata
    assert handler._can_handle(request)
    assert handler._handle_request(request, CLIENT).rr[0].rdata == response.rr[0].rdata


def test_cache_response_ttl_decreases_with_elapsed_time(monkeypatch):
    """Tests that the returned TTL decreases over time while the cached TTL stays unchanged."""
    now = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    request = dnslib.DNSRecord.question("example.com")
    cache_key = CacheKey("example.com", request.q.qtype, request.q.qclass, False)
    response = make_response(request, ttl=10)
    handler = CacheHandler()
    handler._on_response(request, response)

    now[0] = 103.2
    assert handler._can_handle(request)
    cached_response = handler._handle_request(request, CLIENT)

    assert cached_response.rr[0].ttl == 6
    assert handler.cache[cache_key].response.rr[0].ttl == 10


def test_expired_cache_entry_is_refetched_and_replaced(monkeypatch):
    """Tests that expired requests are forwarded and their cache entries are replaced."""
    now = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    request = dnslib.DNSRecord.question("example.com")
    cache_key = CacheKey("example.com", request.q.qtype, request.q.qclass, False)
    handler = CacheHandler()
    handler._on_response(request, make_response(request, ttl=2))

    class AnswerHandler(AbstractDNSHandler):
        def _can_handle(self, request):
            return True

        def _handle_request(self, request, client_address):
            return make_response(request, ttl=20)

    handler.next_handler = AnswerHandler()
    now[0] = 103.0

    # Forwards the request to AnswerHandler as the cache entry has expired and replaces it with the new response
    handler.process_request(request, CLIENT)

    # The cache entry should now be renewed and can be handled by CacheHandler
    assert handler._can_handle(request)
    assert handler.cache[cache_key].response.rr[0].ttl == 20


def test_cache_hit_uses_new_request_id_and_skips_upstream_until_expired(monkeypatch):
    """Tests that cache hits reuse answers with the new request ID until the entry expires."""
    now = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    request = dnslib.DNSRecord.question("example.com")
    handler = CacheHandler()
    upstream_requests = []

    class AnswerHandler(AbstractDNSHandler):
        def _can_handle(self, request):
            return True

        def _handle_request(self, request, client_address):
            upstream_requests.append(request)
            return make_response(request, ttl=2)

    handler.next_handler = AnswerHandler()
    first_response = handler.process_request(request, CLIENT)

    next_request = dnslib.DNSRecord.question("example.com")
    next_request.header.id = (request.header.id + 1) % 65536
    cached_response = handler.process_request(next_request, CLIENT)

    assert len(upstream_requests) == 1
    assert cached_response.header.id == next_request.header.id
    assert cached_response.rr[0].ttl == 2
    assert first_response.header.id == request.header.id

    now[0] = 103.0
    handler.process_request(next_request, CLIENT)

    assert len(upstream_requests) == 2


def test_negative_response_uses_soa_minimum_ttl(monkeypatch):
    """Tests that negative responses use the SOA minimum and return the remaining TTL."""
    now = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    request = dnslib.DNSRecord.question("missing.example.com")
    response = request.reply()
    response.header.rcode = dnslib.RCODE.NXDOMAIN
    # RFC 2308: For NXDOMAIN responses, the SOA section should be included and the minimum TTL should be used for caching
    response.add_auth(
        dnslib.RR(
            "example.com",
            rtype=dnslib.QTYPE.SOA,
            rdata=dnslib.SOA(
                "ns.example.com",
                "hostmaster.example.com",
                (1, 2, 3, 4, 5),
            ),
            ttl=30,
        )
    )
    handler = CacheHandler()
    # Cache the previously built response
    handler._on_response(request, response)

    now[0] = 102.0
    assert handler._can_handle(request)
    cached_response = handler._handle_request(request, CLIENT)

    assert cached_response.auth[0].ttl == 3


def test_nxdomain_cache_ttl_is_limited(monkeypatch):
    """Tests that the cached TTL for an NXDOMAIN response is capped at 30 seconds."""
    now = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    request = dnslib.DNSRecord.question("missing.example.com")
    response = request.reply()
    response.header.rcode = dnslib.RCODE.NXDOMAIN
    response.add_auth(
        dnslib.RR(
            "example.com",
            rtype=dnslib.QTYPE.SOA,
            rdata=dnslib.SOA("ns.example.com", "hostmaster.example.com", (1, 2, 3, 4, 300)),
            ttl=300,
        )
    )
    handler = CacheHandler()

    handler._on_response(request, response)

    cache_key = CacheKey("missing.example.com", request.q.qtype, request.q.qclass, False)
    assert handler.cache[cache_key].expires_at == 130.0


def test_servfail_response_is_not_cached():
    """Tests that SERVFAIL responses are excluded from the cache."""
    request = dnslib.DNSRecord.question("example.com")
    response = make_response(request)
    response.header.rcode = dnslib.RCODE.SERVFAIL
    handler = CacheHandler()

    handler._on_response(request, response)

    assert handler.cache == {}


def test_cache_size_is_limited(monkeypatch):
    """Tests that the cache evicts older entries when it reaches its size limit."""
    monkeypatch.setattr("handler.CacheHandler.MAX_CACHE_SIZE", 2)
    handler = CacheHandler()
    requests = [dnslib.DNSRecord.question(f"example{index}.com") for index in range(3)]

    for request in requests:
        handler._on_response(request, make_response(request))

    assert len(handler.cache) == 2
    assert not handler._can_handle(requests[0])


def test_zero_ttl_response_is_not_cached():
    """Tests that responses with a zero TTL are not cached."""
    request = dnslib.DNSRecord.question("example.com")
    response = make_response(request, ttl=0)
    handler = CacheHandler()

    handler._on_response(request, response)

    assert handler.cache == {}
