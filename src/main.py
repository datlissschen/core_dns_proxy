import socket
import socketserver
import time
import dnslib
import sys
import dnslib.server

from dns_servers import DNSServerGroup
from handler.UpstreamHandler import UpstreamHandler
from handler.AbstractDNSHandler import AbstractDNSHandler
from handler.EntryDNSHandler import EntryDNSHandler

DNS_PORT = 5300 # 5300 for dev, 53 for irl
DNS_IPV4_ADDRESS = "0.0.0.0"
DNS_IPV6_ADDRESS = "::"
ENABLE_IPV6 = True

class CustomDNSResolver(dnslib.server.BaseResolver):

    def __init__(self, entry_handler: AbstractDNSHandler):
        self.entry_handler = entry_handler

    def resolve(self, request: dnslib.DNSRecord, handler: dnslib.server.DNSHandler) -> dnslib.DNSRecord:
        response = self.entry_handler.handle_request(request, handler.client_address)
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


def build_handler_chain() -> AbstractDNSHandler:
    entry_handler = EntryDNSHandler()
    entry_handler.next_handler = UpstreamHandler()  # UpstreamHandler is the next handler in the chain for now
    return entry_handler


def main() -> int:
    print("Starting DNS server...")
    servers = DNSServerGroup(CustomDNSResolver(build_handler_chain()), DNS_PORT)

    try:
        try:
            servers.start_ipv4(DNS_IPV4_ADDRESS)
        except OSError as error:
            print(f"Could not start on IPv4, port {DNS_PORT}: {error}")
            return 1

        if ENABLE_IPV6:
            try:
                servers.start_ipv6(DNS_IPV6_ADDRESS)
            except OSError as error:
                print(f"IPv6 is not available, continuing with IPv4 only: {error}")

        while not servers.failed_servers():
            time.sleep(1)  # Keep the main thread alive to allow DNS server threads to run

        print(f"Server failed: {', '.join(servers.failed_servers())}")
        return 1
    except KeyboardInterrupt:
        return 0
    finally:
        servers.stop()
        print("\nDNS servers stopped.")


if __name__ == "__main__":
    sys.exit(main())