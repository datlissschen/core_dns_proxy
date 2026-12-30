import os
import socket
import socketserver
import logging
import dnslib.server

logger = logging.getLogger("DNSServer")

class LogErrorsMixin:
    def handle_error(self, request, client_address)-> None:
        logger.exception("Request from %s failed", client_address[0])

class UDPServerV4(LogErrorsMixin, socketserver.ThreadingUDPServer):
    daemon_threads = True  # Open requests must not block the shutdown


class TCPServerV4(LogErrorsMixin, socketserver.ThreadingTCPServer):
    daemon_threads = True
    # Linux needs this for quick restart. On Windows it would allow two programs on the same port.
    allow_reuse_address = os.name != "nt"


class IPv6OnlyMixin:
    address_family = socket.AF_INET6

    def server_bind(self) -> None:
        # Only accept IPv6 here
        # => "::" does not collide with "0.0.0.0"
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


class UDPServerV6(IPv6OnlyMixin, UDPServerV4):
    pass


class TCPServerV6(IPv6OnlyMixin, TCPServerV4):
    pass


class DNSServerGroup:
    """Starts, monitors and stops all DNS servers (UDP and TCP, IPv4 and IPv6) together."""

    def __init__(self, resolver: dnslib.server.BaseResolver, port: int):
        self.resolver = resolver
        self.port = port
        self.servers: dict[str, dnslib.server.DNSServer] = {}

    def start_ipv4(self, address: str) -> None:
        self._start_pair("IPv4", address, UDPServerV4, TCPServerV4)

    def start_ipv6(self, address: str) -> None:
        self._start_pair("IPv6", address, UDPServerV6, TCPServerV6)

    def _start_pair(self, family: str, address: str, udp_class: type, tcp_class: type) -> None:
        """Starts UDP and TCP for one address. If one of them fails, none of the two is started."""
        udp = self._create_server(address, udp_class)
        try:
            tcp = self._create_server(address, tcp_class)
        except OSError:
            udp.server.server_close()
            raise

        for protocol, server in (("UDP", udp), ("TCP", tcp)):
            server.start_thread()
            self.servers[f"{family}/{protocol}"] = server
            logger.info("Started on %s/%s [%s]:%d", family, protocol, address, self.port)

    def _create_server(self, address: str, server_class: type) -> dnslib.server.DNSServer:
        # The handlers log requests themselves, dnslib only reports broken packets
        dns_logger = dnslib.server.DNSLogger("error", prefix=False, logf=logger.warning)
        return dnslib.server.DNSServer(self.resolver, address=address, port=self.port, logger=dns_logger, server=server_class)

    def failed_servers(self) -> list[str]:
        return [name for name, server in self.servers.items() if not server.isAlive()]

    def stop(self) -> None:
        for server in self.servers.values():
            server.stop()  # Ends the server loop
            server.server.server_close()  # Releases the port
        self.servers.clear()