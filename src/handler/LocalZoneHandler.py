import ipaddress

import dnslib
from handler.AbstractDNSHandler import AbstractDNSHandler
from typing import cast

class LocalZoneHandler(AbstractDNSHandler):
    """
    LocalZoneHandler answers all requests for the names of the home network, e.g. nas.home.arpa.
    Unknown names of the local zone get NXDOMAIN, so that they never reach the upstream servers.
    """

    def __init__(self, zone: str, hosts: dict[str, list[str]], aliases: dict[str, str], ttl: int = 300):
        self.zone = zone
        self.ttl = ttl
        # The last SOA value tells clients how long they may remember that a name does not exist
        self.soa = dnslib.SOA(f"ns.{zone}", f"hostmaster.{zone}", (1, 3600, 600, 86400, ttl))

        # Full name -> record type -> values
        self.records: dict[str, dict[int, list[dnslib.RD]]] = {zone: {dnslib.QTYPE.SOA: [self.soa]}}
        for host, addresses in hosts.items():
            for address in addresses:
                self._add_address(f"{host}.{zone}", ipaddress.ip_address(address))
        for alias, host in aliases.items():
            self._add(f"{alias}.{zone}", dnslib.QTYPE.CNAME, dnslib.CNAME(f"{host}.{zone}"))

    def _can_handle(self, request: dnslib.DNSRecord) -> bool:
        domain_name = str(request.q.qname).lower().rstrip(".")
        in_zone = domain_name == self.zone or domain_name.endswith(f".{self.zone}")
        self.logger.debug("Checking if %s can handle %s: in_zone=%s, records=%s", self.__class__.__name__, domain_name, in_zone, self.records)
        # "domain_name in self.records" is needed for PTR records, which are not in the zone but are added as reverse pointers
        return in_zone or domain_name in self.records
    
    def _handle_request(self, request: dnslib.DNSRecord, client_address: tuple) -> dnslib.DNSRecord:
        domain_name = str(request.q.qname).lower().rstrip(".")
        self.logger.debug("_handle_request for %s: %s / %s", domain_name, dnslib.QTYPE[request.q.qtype], request.q.qname)
        reply = request.reply()
        if domain_name not in self.records:
            reply.header.rcode = dnslib.RCODE.NXDOMAIN
        else:
            self._add_answers(reply, domain_name, request.q.qtype)

        if not any(record.rtype == request.q.qtype for record in reply.rr):
            reply.add_auth(dnslib.RR(self.zone, dnslib.QTYPE.SOA, rdata=self.soa, ttl=self.ttl))

        return reply

    def _add_address(self, name: str, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
        if address.version == 4:
            self._add(name, dnslib.QTYPE.A, dnslib.A(str(address)))
        else:
            self._add(name, dnslib.QTYPE.AAAA, dnslib.AAAA(str(address)))
        # reverse_pointer: 192.168.178.20 -> 20.178.168.192.in-addr.arpa
        self.logger.debug("Adding reverse pointer for %s: %s", name, address.reverse_pointer)
        self._add(address.reverse_pointer, dnslib.QTYPE.PTR, dnslib.PTR(name))

    def _add(self, name: str, record_type: int, value: dnslib.RD) -> None:
        self.records.setdefault(name, {}).setdefault(record_type, []).append(value)

    def _add_answers(self, reply: dnslib.DNSRecord, domain_name: str, record_type: int) -> None:
        records = self.records[domain_name]
        for record_value in records.get(record_type, []):
            reply.add_answer(dnslib.RR(domain_name, record_type, rdata=record_value, ttl=self.ttl))

        # An alias is answered together with the addresses of its target
        if record_type != dnslib.QTYPE.CNAME:
            for record_value in records.get(dnslib.QTYPE.CNAME, []):
                cname_record = cast(dnslib.CNAME, record_value)
                reply.add_answer(dnslib.RR(domain_name, dnslib.QTYPE.CNAME, rdata=cname_record, ttl=self.ttl))
                self._add_answers(reply, str(cname_record.label).rstrip("."), record_type)