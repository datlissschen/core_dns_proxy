import socket
import struct
import threading

import dnslib
import dnslib.server
import pytest

from dns_servers import DNSServerGroup
from handler.AbstractDNSHandler import AbstractDNSHandler
from handler.UpstreamHandler import UpstreamHandler
from main import CustomDNSResolver

CLIENT = ("127.0.0.1", 12345)


def make_reply(request, ip="1.2.3.4", count=1):
    reply = request.reply()
    for _ in range(count):
        reply.add_answer(dnslib.RR(request.q.qname, rdata=dnslib.A(ip), ttl=60))
    return reply


class FakeUpstream:
    """Real UDP and TCP server on 127.0.0.1. The two functions turn a request into a list of responses."""

    def __init__(self, on_udp, on_tcp=lambda request: []):
        self.on_udp, self.on_tcp = on_udp, on_tcp
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.bind(("127.0.0.1", 0))
        self.tcp.listen()
        self.port = self.tcp.getsockname()[1]
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", self.port))
        threading.Thread(target=self._serve_udp, daemon=True).start()
        threading.Thread(target=self._serve_tcp, daemon=True).start()

    def _serve_udp(self):
        while True:
            try:
                data, address = self.udp.recvfrom(4096)
            except OSError:
                return
            for response in self.on_udp(dnslib.DNSRecord.parse(data)):
                self.udp.sendto(response.pack(), address)

    def _serve_tcp(self):
        while True:
            try:
                connection, _ = self.tcp.accept()
            except OSError:
                return
            with connection:
                data = connection.recv(4096)
                for response in self.on_tcp(dnslib.DNSRecord.parse(data[2:])):
                    raw = response.pack()
                    connection.sendall(struct.pack("!H", len(raw)) + raw)

    def close(self):
        self.udp.close()
        self.tcp.close()


@pytest.fixture
def fake_upstream():
    started = []

    def start(*functions):
        started.append(FakeUpstream(*functions))
        return started[-1]

    yield start
    for upstream in started:
        upstream.close()



def ask(handler: AbstractDNSHandler, name="example.com") -> dnslib.DNSRecord:
    request = dnslib.DNSRecord.question(name)
    response = handler.process_request(request, CLIENT)
    assert response.header.id == request.header.id
    return response


def truncated(request):
    return [request.reply().truncate()]


def test_dead_upstream_returns_servfail(fake_upstream):
    upstream = fake_upstream(lambda request: [])
    response = ask(UpstreamHandler(("127.0.0.1",), upstream.port, timeout=0.3))
    assert response.header.rcode == dnslib.RCODE.SERVFAIL


@pytest.mark.parametrize("error", [TimeoutError("dead"), ConnectionResetError("dead"), dnslib.DNSError("broken")])
def test_second_upstream_takes_over(monkeypatch, error):
    handler = UpstreamHandler(("first", "second"))

    def query(request, upstream):
        if upstream == "first":
            raise error
        return make_reply(request)

    monkeypatch.setattr(handler, "_query", query)
    assert str(ask(handler).rr[0].rdata) == "1.2.3.4"


def test_nxdomain_is_a_valid_answer(monkeypatch):
    handler = UpstreamHandler(("first", "second"))
    asked = []

    def query(request, upstream):
        asked.append(upstream)
        reply = request.reply()
        reply.header.rcode = dnslib.RCODE.NXDOMAIN
        return reply

    monkeypatch.setattr(handler, "_query", query)
    assert ask(handler).header.rcode == dnslib.RCODE.NXDOMAIN
    assert asked == ["first"]


def test_forged_responses_are_ignored(fake_upstream):
    def on_udp(request):
        wrong_id = make_reply(request, "6.6.6.6")
        wrong_id.header.id = (request.header.id + 1) % 65536
        wrong_question = make_reply(dnslib.DNSRecord.question("evil.com"), "6.6.6.6")
        wrong_question.header.id = request.header.id
        return [wrong_id, wrong_question, make_reply(request)]

    upstream = fake_upstream(on_udp)
    response = ask(UpstreamHandler(("127.0.0.1",), upstream.port, timeout=1))
    assert [str(record.rdata) for record in response.rr] == ["1.2.3.4"]


def test_truncated_response_is_fetched_over_tcp(fake_upstream):
    upstream = fake_upstream(truncated, lambda request: [make_reply(request, count=100)])
    response = ask(UpstreamHandler(("127.0.0.1",), upstream.port, timeout=1))
    assert len(response.rr) == 100
    assert response.header.tc == 0


def test_large_response_reaches_the_client_only_over_tcp(fake_upstream):
    upstream = fake_upstream(truncated, lambda request: [make_reply(request, count=100)])
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    proxy = DNSServerGroup(CustomDNSResolver(UpstreamHandler(("127.0.0.1",), upstream.port, timeout=1)), port)
    proxy.start_ipv4("127.0.0.1")
    try:
        question = dnslib.DNSRecord.question("example.com")
        over_udp = dnslib.DNSRecord.parse(question.send("127.0.0.1", port, timeout=3))
        over_tcp = dnslib.DNSRecord.parse(question.send("127.0.0.1", port, tcp=True, timeout=3))
    finally:
        proxy.stop()

    assert over_udp.header.tc == 1
    assert str(over_udp.q.qname) == "example.com."
    assert len(over_tcp.rr) == 100