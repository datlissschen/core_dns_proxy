import dnslib

from handler.AbstractDNSHandler import AbstractDNSHandler
from handler.EntryDNSHandler import EntryDNSHandler

CLIENT = ("127.0.0.1", 12345)


class FakeHandler(AbstractDNSHandler):
    """Answers with the given IP, or passes the request on if ip is None."""

    def __init__(self, ip=None):
        self.ip = ip
        self.calls = 0
        self.seen_responses = []

    def _can_handle(self, request: dnslib.DNSRecord) -> bool:
        return self.ip is not None

    def _handle_request(self, request, client_address) -> dnslib.DNSRecord:
        self.calls += 1
        reply = request.reply()
        reply.add_answer(dnslib.RR(request.q.qname, rdata=dnslib.A(self.ip), ttl=60))
        return reply

    def _on_response(self, request, response):
        self.seen_responses.append(response)


def build_chain(*handlers):
    for current, following in zip(handlers, handlers[1:]):
        current.next_handler = following
    return handlers[0]


def ask(chain: AbstractDNSHandler) -> dnslib.DNSRecord:
    return chain.process_request(dnslib.DNSRecord.question("example.com"), CLIENT)


def test_middle_handler_answers_and_stops_the_chain():
    middle, last = FakeHandler("1.1.1.1"), FakeHandler("2.2.2.2")
    response = ask(build_chain(EntryDNSHandler(), middle, last))
    assert str(response.rr[0].rdata) == "1.1.1.1"
    assert last.calls == 0


def test_request_is_passed_on_and_response_is_reported_back():
    middle, last = FakeHandler(), FakeHandler("2.2.2.2")
    response = ask(build_chain(EntryDNSHandler(), middle, last))
    assert str(response.rr[0].rdata) == "2.2.2.2"
    assert middle.calls == 0 # The middle handler cannot answer, so it does not call _handle_request
    assert last.calls == 1 # The last handler can answer, so it calls _handle_request
    assert middle.seen_responses == [response]


def test_end_of_chain_without_answer_returns_servfail():
    response = ask(build_chain(EntryDNSHandler(), FakeHandler()))
    assert response.header.rcode == dnslib.RCODE.SERVFAIL