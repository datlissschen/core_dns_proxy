import dnslib

class AbstractDNSHandler:

    next_handler: 'AbstractDNSHandler | None' = None

    def handle_request(self, request: dnslib.DNSRecord, client_address: tuple) -> dnslib.DNSRecord:
        """
        This function must not be overwritten by the handler implementations!
        It is the public interface used by other handlers to invoke the current handler.
        """
        if self.next_handler is not None:
            print(f"[{self.__class__.__name__} -> {self.next_handler.__class__.__name__}] Forwarding request: {dnslib.QTYPE[request.q.qtype]} / {request.q.qname}")
            return self.next_handler.handle_request(request, client_address)
        
        print(f"[{self.__class__.__name__}] Handling request: {dnslib.QTYPE[request.q.qtype]} / {request.q.qname}")
        return self._handle_request(request, client_address)

    def _handle_request(self, request: dnslib.DNSRecord, client_address: tuple) -> dnslib.DNSRecord:
        """
        This function should not be called outside of a handler class!
        """
        raise NotImplementedError("Subclasses must implement this method.")