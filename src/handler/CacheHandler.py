from collections import OrderedDict
from dataclasses import dataclass
import threading
import time

import dnslib

from handler.AbstractDNSHandler import AbstractDNSHandler
import utils


MAX_CACHE_SIZE = 1000
NXDOMAIN_TTL = 30


@dataclass(frozen=True)
class CacheKey:
    domain_name: str
    record_type: int
    record_class: int
    dnssec: bool


@dataclass
class CacheEntry:
    response: dnslib.DNSRecord
    expires_at: float


class CacheHandler(AbstractDNSHandler):

    """
    A DNS handler that caches responses to reduce the number of requests to the upstream server.
    """

    def __init__(self):
        self.cache: OrderedDict[CacheKey, CacheEntry] = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def _make_cache_key(request: dnslib.DNSRecord) -> CacheKey:
        domain_name = utils.extract_domain_name(request)
        dnssec = any(
            record.rtype == dnslib.QTYPE.OPT and bool(record.get_do())
            for record in request.ar
        )
        return CacheKey(
            domain_name,
            record_type=request.q.qtype,
            record_class=request.q.qclass,
            dnssec=dnssec,
        )

    def _store_response(self, cache_key: CacheKey, response: dnslib.DNSRecord) -> bool:
        if response.header.rcode == dnslib.RCODE.SERVFAIL:
            return False

        ttl = utils.get_response_ttl(response)
        if response.header.rcode == dnslib.RCODE.NXDOMAIN:
            ttl = min(ttl, NXDOMAIN_TTL)
        if ttl <= 0:
            with self._lock:
                self.cache.pop(cache_key, None)
            return False

        with self._lock:
            self.cache[cache_key] = CacheEntry(response, time.monotonic() + ttl)
            self.cache.move_to_end(cache_key)
            while len(self.cache) > MAX_CACHE_SIZE:
                self.cache.popitem(last=False)
        return True

    def _can_handle(self, request: dnslib.DNSRecord) -> bool:
        """
        Return True if the request is present in the cache and has not expired, False otherwise.
        """
        cache_key = self._make_cache_key(request)
        with self._lock:
            cache_entry = self.cache.get(cache_key)
            cache_hit = cache_entry is not None and time.monotonic() < cache_entry.expires_at
            if cache_hit:
                self.cache.move_to_end(cache_key)
            elif cache_entry is not None:
                del self.cache[cache_key]
        self.logger.debug("Checking if %s can handle %s: cache_key=%s, cache_hit=%s", self.__class__.__name__, cache_key.domain_name, cache_key, cache_hit)
        return cache_hit

    def _handle_request(self, request: dnslib.DNSRecord, client_address: tuple) -> dnslib.DNSRecord:
        """
        Return a cached response to answer the request.
        Updates the TTL of the cached response to reflect the remaining time until expiration.
        """
        cache_key = self._make_cache_key(request)
        with self._lock:
            cache_entry = self.cache[cache_key]
            self.cache.move_to_end(cache_key)
            response = dnslib.DNSRecord.parse(cache_entry.response.pack())
            remaining_ttl = max(0, int(cache_entry.expires_at - time.monotonic()))
        for record in response.rr + response.auth + response.ar:
            if record.rtype == dnslib.QTYPE.OPT:
                continue
            record.ttl = min(utils.get_record_ttl(record), remaining_ttl)
        response.header.id = request.header.id
        self.logger.debug("Cache hit for %s: %s", cache_key, response)
        return response

    def _on_response(self, request: dnslib.DNSRecord, response: dnslib.DNSRecord) -> None:
        """
        Stores the response in the cache if it is cacheable.
        """
        cache_key = self._make_cache_key(request)
        if not self._store_response(cache_key, response):
            self.logger.debug("Not caching response for %s: response is not cacheable", cache_key)
            return
        self.logger.debug("Cached response for %s: %s", cache_key, response)