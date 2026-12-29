import dnslib
from handler.AbstractDNSHandler import AbstractDNSHandler

class EntryDNSHandler(AbstractDNSHandler):
    """
    EntryDNSHandler is responsible for handling DNS requests at the entry point of the DNS server.
    It acts as the starting point for the DNS request handling chain.
    """

    def __init__(self):
        self.next_handler = None  # Placeholder for the next handler in the chain

    def _handle_request(self, request: dnslib.DNSRecord, client_address: tuple) -> dnslib.DNSRecord:
        # If there is no next handler after the EntryDNSHandler, return a default response like NXDOMAIN.
        response = request.reply()
        response.header.rcode = dnslib.RCODE.NXDOMAIN
        return response