from collections.abc import Callable

from config import Config, ConfigError
from handler.AbstractDNSHandler import AbstractDNSHandler
from handler.CacheHandler import CacheHandler
from handler.EntryDNSHandler import EntryDNSHandler
from handler.UpstreamHandler import UpstreamHandler
from handler.LocalZoneHandler import LocalZoneHandler

def _create_cache(config: Config) -> AbstractDNSHandler:
    return CacheHandler()

def _create_local_zone(config: Config) -> AbstractDNSHandler:
    zone = config.local_zone
    return LocalZoneHandler(zone.name, zone.hosts, zone.aliases, zone.ttl)

def _create_upstream(config: Config) -> AbstractDNSHandler:
    return UpstreamHandler(tuple(config.upstream.servers), timeout=config.upstream.timeout)

# Name in config.toml -> function that creates the handler. New handlers are registered here.
HANDLER_FACTORIES: dict[str, Callable[[Config], AbstractDNSHandler]] = {
    "cache": _create_cache,
    "upstream": _create_upstream,
    "local_zone": _create_local_zone
}


def build_handler_chain(config: Config) -> AbstractDNSHandler:
    """Creates the chain from chain.handlers and returns its first handler."""
    names = config.chain.handlers
    unknown = [name for name in names if name not in HANDLER_FACTORIES]
    if unknown:
        raise ConfigError(f"Unknown handler in chain.handlers: {', '.join(unknown)}")
    if len(set(names)) != len(names):
        raise ConfigError("chain.handlers contains a handler more than once")
    if "upstream" in names and names[-1] != "upstream":
        raise ConfigError("upstream must be the last handler, because it answers every request")

    entry_handler = EntryDNSHandler()
    current = entry_handler
    for name in names:
        current.next_handler = HANDLER_FACTORIES[name](config)
        current = current.next_handler
    return entry_handler