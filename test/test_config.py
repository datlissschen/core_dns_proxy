import dnslib
import pytest

from chain import build_handler_chain
from config import Config, ConfigError, load_config
from handler.UpstreamHandler import UpstreamHandler


@pytest.fixture
def load(tmp_path):
    def load_text(text):
        path = tmp_path / "config.toml"
        path.write_text(text, encoding="utf-8")
        return load_config(path)

    return load_text


def test_project_config_is_valid():
    build_handler_chain(load_config())


def test_missing_values_use_defaults(load):
    config = load("[server]\nport = 53")
    assert config.server.port == 53
    assert config.server.ipv4_address == "0.0.0.0"
    assert config.upstream == Config().upstream


def test_missing_file_is_reported(tmp_path):
    with pytest.raises(ConfigError, match="Cannot read"):
        load_config(tmp_path / "missing.toml")


@pytest.mark.parametrize("text, message", [
    ("[server", "not valid TOML"),
    ("[servr]\nport = 53", "Unknown section: servr"),
    ("[server]\nprot = 53", "Unknown setting in .server.: prot"),
    ("[server]\nport = '53'", "server.port must be of type int"),
    ("[server]\nport = true", "server.port must be of type int"),
    ("[server]\nport = 70000", "between 1 and 65535"),
    ("[server]\nipv4_address = '::'", "not an IPv4 address"),
    ("[logging]\nlevel = 'LOUD'", "logging.level"),
    ("[upstream]\nservers = []", "at least one"),
    ("[upstream]\nservers = ['dns.google']", "not an IP address"),
    ("[upstream]\ntimeout = 0", "greater than 0"),
])
def test_invalid_config_is_rejected(load, text, message):
    with pytest.raises(ConfigError, match=message):
        load(text)


def test_upstream_settings_reach_the_handler(load):
    config = load("[upstream]\nservers = ['9.9.9.9']\ntimeout = 1")
    handler = build_handler_chain(config).next_handler
    assert isinstance(handler, UpstreamHandler)
    assert handler.upstreams == ("9.9.9.9",)
    assert handler.timeout == 1


def test_handler_can_be_switched_off(load):
    chain = build_handler_chain(load("[chain]\nhandlers = []"))
    response = chain.process_request(dnslib.DNSRecord.question("example.com"), ("127.0.0.1", 12345))
    assert chain.next_handler is None
    assert response.header.rcode == dnslib.RCODE.SERVFAIL


@pytest.mark.parametrize("names, message", [
    ("['not_a_handler']", "Unknown handler"),
    ("['upstream', 'upstream']", "more than once"),
])
def test_invalid_chain_is_rejected(load, names, message):
    with pytest.raises(ConfigError, match=message):
        build_handler_chain(load(f"[chain]\nhandlers = {names}"))