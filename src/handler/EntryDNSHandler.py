import dnslib
from handler.AbstractDNSHandler import AbstractDNSHandler
import logging

class EntryDNSHandler(AbstractDNSHandler):
    """
    EntryDNSHandler is responsible for handling DNS requests at the entry point of the DNS server.
    It acts as the starting point for the DNS request handling chain.
    """

    def __init__(self):
        self.next_handler = None  # Placeholder for the next handler in the chain

    def _can_handle(self, request: dnslib.DNSRecord) -> bool:
        return False  # Entry handler does not handle requests itself, it passes them on

    def _handle_request(self, request: dnslib.DNSRecord, client_address: tuple) -> dnslib.DNSRecord:
        self.logger.info("Request from %s: %s / %s", client_address[0], dnslib.QTYPE[request.q.qtype], request.q.qname)
        return dnslib.DNSRecord()