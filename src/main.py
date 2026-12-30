import socket
import socketserver
import time
import dnslib
import sys
import dnslib.server
import logging
from pathlib import Path

from dns_servers import DNSServerGroup
from handler.UpstreamHandler import UpstreamHandler
from handler.AbstractDNSHandler import AbstractDNSHandler
from handler.EntryDNSHandler import EntryDNSHandler
from chain import build_handler_chain
from config import DEFAULT_CONFIG, DEFAULT_CONFIG_PATH, load_config, ConfigError

DNS_PORT = 5300 # 5300 for dev, 53 for irl
DNS_IPV4_ADDRESS = "0.0.0.0"
DNS_IPV6_ADDRESS = "::"
ENABLE_IPV6 = True

logger = logging.getLogger("Main")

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


def main(config_path: Path = DEFAULT_CONFIG_PATH) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s [%(name)s] %(message)s")

    try:
        config = load_config(config_path)
        entry_handler = build_handler_chain(config)
    except ConfigError as error:
        logger.error("Invalid configuration: %s", error)
        return 1

    logging.getLogger().setLevel(config.logging.level)
    logger.info("Active handlers: %s", " -> ".join(["entry", *config.chain.handlers]))
    servers = DNSServerGroup(CustomDNSResolver(entry_handler), config.server.port)

    try:
        try:
            servers.start_ipv4(config.server.ipv4_address)
        except OSError as error:
            logger.error("Could not start on IPv4, port %d: %s", config.server.port, error)
            return 1

        if config.server.enable_ipv6:
            try:
                servers.start_ipv6(config.server.ipv6_address)
            except OSError as error:
                logger.warning("IPv6 is not available, continuing with IPv4 only: %s", error)

        while not servers.failed_servers():
            time.sleep(1)  # Keep the main thread alive to allow DNS server threads to run

        logger.error("Server failed: %s", ", ".join(servers.failed_servers()))
        return 1
    except KeyboardInterrupt:
        return 0
    finally:
        servers.stop()
        logger.info("DNS servers stopped")


if __name__ == "__main__":
    sys.exit(main())

