import dnslib
import pytest

from config import ConfigError, load_config
from handler.AbstractDNSHandler import AbstractDNSHandler
from handler.LocalZoneHandler import LocalZoneHandler


class UpstreamSpy(AbstractDNSHandler):
    """Stands in for the upstream and remembers every name that reaches it."""

    def __init__(self):
        self.names = []

    def _can_handle(self, request: dnslib.DNSRecord) -> bool:
        return True

    def _handle_request(self, request, client_address):
        self.names.append(str(request.q.qname))
        return request.reply()


@pytest.fixture
def upstream():
    return UpstreamSpy()


@pytest.fixture
def ask(upstream):
    zone = LocalZoneHandler(
        "home.arpa",
        hosts={"router": ["192.168.178.1"], "nas": ["192.168.178.20", "fd00::20"]},
        aliases={"media": "nas"},
    )
    zone.next_handler = upstream

    def ask_zone(name, record_type="A"):
        request = dnslib.DNSRecord.question(name, record_type)
        response = zone.process_request(request, ("127.0.0.1", 12345))
        return dnslib.DNSRecord.parse(response.pack())  # As the client would see it

    return ask_zone


def values(response):
    return [(dnslib.QTYPE[record.rtype], str(record.rdata)) for record in response.rr]


@pytest.mark.parametrize("name, record_type, expected", [
    ("nas.home.arpa", "A", [("A", "192.168.178.20")]),
    ("NAS.Home.Arpa", "A", [("A", "192.168.178.20")]),
    ("nas.home.arpa", "AAAA", [("AAAA", "fd00::20")]),
    ("media.home.arpa", "A", [("CNAME", "nas.home.arpa."), ("A", "192.168.178.20")]),
    ("media.home.arpa", "CNAME", [("CNAME", "nas.home.arpa.")]),
    ("20.178.168.192.in-addr.arpa", "PTR", [("PTR", "nas.home.arpa.")]),
    (f"0.2.{'0.' * 28}d.f.ip6.arpa", "PTR", [("PTR", "nas.home.arpa.")]),
])
def test_local_names_are_answered(ask, upstream, name, record_type, expected):
    response = ask(name, record_type)
    assert response.header.rcode == dnslib.RCODE.NOERROR
    assert values(response) == expected
    assert upstream.names == []


@pytest.mark.parametrize("name", ["printer.home.arpa", "x.nas.home.arpa"])
def test_unknown_local_name_is_nxdomain(ask, upstream, name):
    response = ask(name)
    assert response.header.rcode == dnslib.RCODE.NXDOMAIN
    assert response.auth[0].rtype == dnslib.QTYPE.SOA
    assert upstream.names == []


def test_known_name_without_this_record_type_is_empty(ask, upstream):
    response = ask("router.home.arpa", "AAAA")
    assert response.header.rcode == dnslib.RCODE.NOERROR
    assert response.rr == []
    assert response.auth[0].rtype == dnslib.QTYPE.SOA
    assert upstream.names == []


@pytest.mark.parametrize("name", ["example.com", "myhome.arpa", "nas.home.arpa.example.com"])
def test_other_names_are_passed_on(ask, upstream, name):
    ask(name)
    assert upstream.names == [f"{name}."]


@pytest.mark.parametrize("text, message", [
    ("name = 'Home Arpa'", "local_zone.name"),
    ("ttl = 0", "local_zone.ttl"),
    ("[local_zone.hosts]\nNAS = ['192.168.178.20']", "is not valid"),
    ("[local_zone.hosts]\nnas = '192.168.178.20'", "must be a list"),
    ("[local_zone.hosts]\nnas = ['192.168.178.300']", "not an IP address"),
    ("[local_zone.hosts]\nnas = [20]", "not an IP address"),
    ("[local_zone.aliases]\nmedia = 'nas'", "must point to a name"),
    ("[local_zone.hosts]\nnas = ['10.0.0.1']\n[local_zone.aliases]\nnas = 'nas'", "already exists"),
])
def test_invalid_zone_config_is_rejected(tmp_path, text, message):
    path = tmp_path / "config.toml"
    path.write_text(f"[local_zone]\n{text}", encoding="utf-8")
    with pytest.raises(ConfigError, match=message):
        load_config(path)