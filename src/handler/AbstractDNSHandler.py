import dnslib
import logging

class AbstractDNSHandler:

    next_handler: 'AbstractDNSHandler | None' = None

    @property
    def logger(self) -> logging.Logger:
        return logging.getLogger(self.__class__.__name__)

    def process_request(self, request: dnslib.DNSRecord, client_address: tuple) -> dnslib.DNSRecord:
        """
        This function must not be overwritten by the handler implementations!
        It is the public interface used by other handlers to invoke the current handler.
        """
        question = f"{dnslib.QTYPE[request.q.qtype]} / {request.q.qname}"

        if self._can_handle(request):
            response = self._handle_request(request, client_address)
            self.logger.info("Answered: %s", question)
            return response
        elif self.next_handler is not None:
            # Pass the request on to the next handler
            self.logger.debug("Forwarding to %s: %s", self.next_handler.__class__.__name__, question)
            response = self.next_handler.process_request(request, client_address)
            self._on_response(request, response)
            return response
        else:
            # Request is stuck in the chain, as the current handler cannot handle it and there is no next handler to forward it to
            self.logger.warning("No handler can handle the request: %s", question)
            reply = request.reply()
            reply.header.rcode = dnslib.RCODE.SERVFAIL
            return reply

    def _can_handle(self, request: dnslib.DNSRecord) -> bool:
        """
        Return True if this handler can handle the request, False otherwise.
        """
        raise NotImplementedError("Subclasses must implement this method.")
    
    def _handle_request(self, request: dnslib.DNSRecord, client_address: tuple) -> dnslib.DNSRecord:
        """
        This function should not be called outside of a handler class!
        Return a response to answer the request.
        """
        raise NotImplementedError("Subclasses must implement this method.")

    def _on_response(self, request: dnslib.DNSRecord, response: dnslib.DNSRecord) -> None:
        """
        Optional hook, called when a later handler has answered (e.g. to fill the cache).
        """
        pass