import dnslib
import secrets
import socket
import struct
import time
import logging
from handler.AbstractDNSHandler import AbstractDNSHandler

class UpstreamHandler(AbstractDNSHandler):
    """
    UpstreamHandler acts as the final handler in the DNS request handling chain, forwarding requests to an upstream DNS server and returning the response back to the client.
    It acts as a bridge between the local DNS server and the external DNS infrastructure.
    """

    def __init__(self, upstreams: tuple[str, ...] = ("8.8.8.8", "1.1.1.1"), port: int = 53, timeout: float = 2.0):
        self.upstreams = upstreams
        self.port = port
        self.timeout = timeout  # Seconds per upstream server and protocol

    def _can_handle(self, request: dnslib.DNSRecord) -> bool:
        """
        UpstreamHandler can handle any DNS request, as it forwards all requests to upstream servers.
        """
        return True

    def _handle_request(self, request: dnslib.DNSRecord, client_address: tuple) -> dnslib.DNSRecord:
        failed_response = None

        for upstream in self.upstreams:
            try:
                response = self._query(request, upstream)
            except (OSError, dnslib.DNSError) as error:  # OSError includes timeouts
                self.logger.warning("%s failed: %r", upstream, error)
                continue

            response.header.id = request.header.id  # The client expects its own ID
            if response.header.rcode in (dnslib.RCODE.SERVFAIL, dnslib.RCODE.REFUSED):
                self.logger.warning("%s returned %s", upstream, dnslib.RCODE[response.header.rcode])
                failed_response = response
                continue

            self.logger.debug("%s answered: %s, %d records", upstream, dnslib.RCODE[response.header.rcode], len(response.rr))
            return response

        if failed_response is not None:
            return failed_response

        reply = request.reply()
        reply.header.rcode = dnslib.RCODE.SERVFAIL
        return reply

    def _query(self, request: dnslib.DNSRecord, upstream: str) -> dnslib.DNSRecord:
        # A new random ID per query makes it harder to inject a forged response
        query_id = secrets.randbelow(65536)
        data = struct.pack("!H", query_id) + request.pack()[2:]

        response = self._query_udp(request, query_id, data, upstream)
        if response.header.tc:
            self.logger.debug("Response from %s was truncated, retrying over TCP", upstream)
            response = self._query_tcp(request, query_id, data, upstream)
        return response

    def _query_udp(self, request: dnslib.DNSRecord, query_id: int, data: bytes, upstream: str) -> dnslib.DNSRecord:
        family = socket.AF_INET6 if ":" in upstream else socket.AF_INET
        deadline = time.monotonic() + self.timeout

        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.connect((upstream, self.port))  # Only accept packets from this server
            sock.send(data)
            while (remaining := deadline - time.monotonic()) > 0:
                sock.settimeout(remaining)
                try:
                    response = dnslib.DNSRecord.parse(sock.recv(65535))
                except dnslib.DNSError:
                    continue  # Ignore broken packets and keep waiting
                if self._is_matching(request, query_id, response):
                    return response
                self.logger.warning("Ignored a response from %s that does not match the request", upstream)
        raise TimeoutError("timed out")

    def _query_tcp(self, request: dnslib.DNSRecord, query_id: int, data: bytes, upstream: str) -> dnslib.DNSRecord:
        with socket.create_connection((upstream, self.port), timeout=self.timeout) as sock:
            sock.sendall(struct.pack("!H", len(data)) + data)  # TCP messages start with their length
            length = struct.unpack("!H", self._receive_exactly(sock, 2))[0]
            response = dnslib.DNSRecord.parse(self._receive_exactly(sock, length))
        if not self._is_matching(request, query_id, response):
            raise dnslib.DNSError("Response does not match the request")
        return response

    @staticmethod
    def _receive_exactly(sock: socket.socket, length: int) -> bytes:
        data = b""
        while len(data) < length:
            chunk = sock.recv(length - len(data))
            if not chunk:
                raise ConnectionError("Connection closed too early")
            data += chunk
        return data

    @staticmethod
    def _is_matching(request: dnslib.DNSRecord, query_id: int, response: dnslib.DNSRecord) -> bool:
        if response.header.id != query_id or response.header.qr != 1:  # qr: 1 = response, 0 = request
            return False
        if response.header.tc and not response.questions:
            return True  # Some servers shorten a truncated response down to its header
        return (
            len(response.questions) == 1
            and str(response.q.qname).lower() == str(request.q.qname).lower()
            and response.q.qtype == request.q.qtype
            and response.q.qclass == request.q.qclass
        )