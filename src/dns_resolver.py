
import dnslib.server
from handler.AbstractDNSHandler import AbstractDNSHandler
import dnslib

class CustomDNSResolver(dnslib.server.BaseResolver):

    def __init__(self, entry_handler: AbstractDNSHandler):
        self.entry_handler = entry_handler

    def resolve(self, request: dnslib.DNSRecord, handler: dnslib.server.DNSHandler) -> dnslib.DNSRecord:
        response = self.entry_handler.process_request(request, handler.client_address)
        if handler.protocol == "udp" and len(response.pack()) > self._max_udp_size(request):
            response = request.reply()
            response.header.tc = 1  # Tells the client to ask again over TCP
        return response

    @staticmethod
    def _max_udp_size(request: dnslib.DNSRecord) -> int:
        for record in request.ar:
            if record.rtype == dnslib.QTYPE.OPT:  # The client announces limit via EDNS
                return max(512, min(record.edns_len, 1232))
        return 512  # Limit for clients without EDNS