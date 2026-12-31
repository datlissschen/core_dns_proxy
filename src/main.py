import time
import sys
import logging
from pathlib import Path

from dns_resolver import CustomDNSResolver
from dns_servers import DNSServerGroup
from handler.UpstreamHandler import UpstreamHandler
from handler.AbstractDNSHandler import AbstractDNSHandler
from handler.EntryDNSHandler import EntryDNSHandler
from chain import build_handler_chain
from config import DEFAULT_CONFIG_PATH, load_config, ConfigError

logger = logging.getLogger("Main")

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

