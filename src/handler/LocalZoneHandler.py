import ipaddress

import dnslib
from handler.AbstractDNSHandler import AbstractDNSHandler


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

    def _add_address(self, name: str, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
        if address.version == 4:
            self._add(name, dnslib.QTYPE.A, dnslib.A(str(address)))
        else:
            self._add(name, dnslib.QTYPE.AAAA, dnslib.AAAA(str(address)))
        # reverse_pointer: 192.168.178.20 -> 20.178.168.192.in-addr.arpa
        self._add(address.reverse_pointer, dnslib.QTYPE.PTR, dnslib.PTR(name))

    def _add(self, name: str, record_type: int, value: dnslib.RD) -> None:
        self.records.setdefault(name, {}).setdefault(record_type, []).append(value)

    def _handle_request(self, request: dnslib.DNSRecord, client_address: tuple) -> dnslib.DNSRecord | None:
        name = str(request.q.qname).lower().rstrip(".")
        in_zone = name == self.zone or name.endswith(f".{self.zone}")
        if not in_zone and name not in self.records:
            return None  # Not our name, the next handler is responsible

        reply = request.reply()
        if name not in self.records:
            reply.header.rcode = dnslib.RCODE.NXDOMAIN
        else:
            self._add_answers(reply, name, request.q.qtype)

        if in_zone and not any(record.rtype == request.q.qtype for record in reply.rr):
            reply.add_auth(dnslib.RR(self.zone, dnslib.QTYPE.SOA, rdata=self.soa, ttl=self.ttl))
        return reply

    def _add_answers(self, reply: dnslib.DNSRecord, name: str, record_type: int) -> None:
        records = self.records[name]
        for value in records.get(record_type, []):
            reply.add_answer(dnslib.RR(name, record_type, rdata=value, ttl=self.ttl))

        # An alias is answered together with the addresses of its target
        if record_type != dnslib.QTYPE.CNAME:
            for value in records.get(dnslib.QTYPE.CNAME, []):
                reply.add_answer(dnslib.RR(name, dnslib.QTYPE.CNAME, rdata=value, ttl=self.ttl))
                self._add_answers(reply, str(value.label).rstrip("."), record_type)