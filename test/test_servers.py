import socket

import dnslib
import dnslib.server
import pytest

from dns_servers import DNSServerGroup


class FixedResolver(dnslib.server.BaseResolver):
    def resolve(self, request, handler):
        reply = request.reply()
        reply.add_answer(dnslib.RR(request.q.qname, rdata=dnslib.A("1.2.3.4"), ttl=60))
        return reply


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
def group():
    servers = DNSServerGroup(FixedResolver(), free_port())
    yield servers
    servers.stop()


def ask(address, port, tcp, ipv6=False):
    question = dnslib.DNSRecord.question("example.com")
    raw = question.send(address, port, tcp=tcp, timeout=2, ipv6=ipv6)
    return str(dnslib.DNSRecord.parse(raw).rr[0].rdata)


@pytest.mark.parametrize("tcp", [False, True], ids=["udp", "tcp"])
def test_ipv4_answers(group, tcp):
    group.start_ipv4("127.0.0.1")
    assert ask("127.0.0.1", group.port, tcp) == "1.2.3.4"


@pytest.mark.parametrize("tcp", [False, True], ids=["udp", "tcp"])
def test_ipv6_answers_next_to_ipv4(group, tcp):
    group.start_ipv4("0.0.0.0")
    try:
        group.start_ipv6("::")
    except OSError:
        pytest.skip("IPv6 is not available on this system")
    assert ask("::1", group.port, tcp, ipv6=True) == "1.2.3.4"
    assert ask("127.0.0.1", group.port, tcp) == "1.2.3.4"


def test_stop_releases_the_port(group):
    group.start_ipv4("127.0.0.1")
    group.stop()
    group.start_ipv4("127.0.0.1")
    assert ask("127.0.0.1", group.port, tcp=True) == "1.2.3.4"


def test_failed_server_is_detected(group):
    group.start_ipv4("127.0.0.1")
    assert group.failed_servers() == []
    group.servers["IPv4/TCP"].stop()
    group.servers["IPv4/TCP"].thread.join(timeout=2)
    assert group.failed_servers() == ["IPv4/TCP"]


def test_occupied_port_starts_neither_udp_nor_tcp(group):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
        blocker.bind(("127.0.0.1", group.port))
        blocker.listen()
        with pytest.raises(OSError):
            group.start_ipv4("127.0.0.1")
    assert group.servers == {}