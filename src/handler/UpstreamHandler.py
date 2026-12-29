import dnslib
from handler.AbstractDNSHandler import AbstractDNSHandler

class UpstreamHandler(AbstractDNSHandler):
    """
    UpstreamHandler acts as the final handler in the DNS request handling chain, forwarding requests to an upstream DNS server and returning the response back to the client.
    It acts as a bridge between the local DNS server and the external DNS infrastructure.
    """

    def __init__(self):
        self.next_handler = None

    def _handle_request(self, request: dnslib.DNSRecord, client_address: tuple) -> dnslib.DNSRecord:
        print(f"[UpstreamHandler] Forwarding to upstream DNS server: {dnslib.QTYPE[request.q.qtype]} / {request.q.qname}")
        #response = request.reply()
        # Add your logic to forward the request to an upstream DNS server here
        raw_response = request.send("8.8.8.8", timeout=5) # Forward the request to Google's public DNS server
        response = dnslib.DNSRecord.parse(raw_response)
        print(f"[UpstreamHandler] Received response from upstream DNS server for {dnslib.QTYPE[request.q.qtype]} / {request.q.qname}: {response.rr}")
        return response