import socket
import socketserver
import time
import dnslib
import dnslib.server
from handler.UpstreamHandler import UpstreamHandler
from handler.AbstractDNSHandler import AbstractDNSHandler
from handler.EntryDNSHandler import EntryDNSHandler

DNS_PORT = 53
DNS_IPV4_ADDRESS = "0.0.0.0"
DNS_IPV6_ADDRESS = "::"

class CustomDNSResolver(dnslib.server.BaseResolver):

    def __init__(self):
        self.entry_handler: AbstractDNSHandler | None = None # Placeholder for the entry handler

    def resolve(self, request: dnslib.DNSRecord, handler: dnslib.server.DNSHandler) -> dnslib.DNSRecord:
        # Custom logic for resolving DNS requests can be added here
        if self.entry_handler is None:
            raise ValueError("Entry handler is not set.")
        response = self.entry_handler.handle_request(request, handler.client_address)
        return response

class ThreadingUDPServerV6(socketserver.ThreadingUDPServer):
    # Override the default AF_INET to enable IPv6
    address_family = socket.AF_INET6

def start_dns_server_ipv4(resolver: CustomDNSResolver) -> dnslib.server.DNSServer:
    dns_server = dnslib.server.DNSServer(resolver, port=DNS_PORT, address=DNS_IPV4_ADDRESS, tcp=True, server=socketserver.ThreadingUDPServer)
    dns_server.start_thread()
    print(f"DNS server started on IPv4 {DNS_IPV4_ADDRESS}:{DNS_PORT}")
    return dns_server

def start_dns_server_ipv6(resolver: CustomDNSResolver) -> dnslib.server.DNSServer:
    dns_server = dnslib.server.DNSServer(resolver, port=DNS_PORT, address=DNS_IPV6_ADDRESS, tcp=True, server=ThreadingUDPServerV6)
    dns_server.start_thread()
    print(f"DNS server started on IPv6 {DNS_IPV6_ADDRESS}:{DNS_PORT}")
    return dns_server

def main() -> None:
    print("Starting DNS server...")
    resolver = CustomDNSResolver()

    # Set up the DNS request handling chain
    entry_handler = EntryDNSHandler()
    entry_handler.next_handler = UpstreamHandler() # UpstreamHandler is the next handler in the chain for now

    resolver.entry_handler = entry_handler  # Set the entry handler for the resolver

    dns_server_v4 = start_dns_server_ipv4(resolver)
    dns_server_v6 = start_dns_server_ipv6(resolver)

    try:
        while dns_server_v4.isAlive() and dns_server_v6.isAlive(): # Both have to be alive to keep the main thread running
            time.sleep(1)  # Keep the main thread alive to allow DNS server threads to run
    except KeyboardInterrupt:
        dns_server_v4.stop()
        dns_server_v6.stop()
        print("\nDNS servers stopped.")

if __name__ == "__main__":
    main()