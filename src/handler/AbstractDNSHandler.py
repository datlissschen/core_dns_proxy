import dnslib

class AbstractDNSHandler:

    next_handler: 'AbstractDNSHandler | None' = None

    def handle_request(self, request: dnslib.DNSRecord, client_address: tuple) -> dnslib.DNSRecord:
        """
        This function must not be overwritten by the handler implementations!
        It is the public interface used by other handlers to invoke the current handler.
        """
        name = self.__class__.__name__
        question = f"{dnslib.QTYPE[request.q.qtype]} / {request.q.qname}"

        # 1. The current handler gets the first chance to answer
        response = self._handle_request(request, client_address)
        if response is not None:
            print(f"[{name}] Answered: {question}")
            return response

        # 2. End of the chain and nobody answered
        if self.next_handler is None:
            print(f"[{name}] No handler answered: {question}")
            reply = request.reply()
            reply.header.rcode = dnslib.RCODE.SERVFAIL
            return reply

        # 3. Pass the request on to the next handler
        print(f"[{name} -> {self.next_handler.__class__.__name__}] Forwarding request: {question}")
        response = self.next_handler.handle_request(request, client_address)
        self._on_response(request, response)
        return response

    def _handle_request(self, request: dnslib.DNSRecord, client_address: tuple) -> dnslib.DNSRecord | None:
        """
        This function should not be called outside of a handler class!
        Return a response to answer the request, or None to pass it on to the next handler.
        """
        raise NotImplementedError("Subclasses must implement this method.")

    def _on_response(self, request: dnslib.DNSRecord, response: dnslib.DNSRecord) -> None:
        """
        Optional hook, called when a later handler has answered (e.g. to fill the cache).
        """