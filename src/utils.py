import dnslib

@staticmethod
def extract_domain_name(request: dnslib.DNSRecord) -> str:
    """
    Extracts the domain name from a DNS request.
    """
    return str(request.q.qname).lower().rstrip(".")

@staticmethod
def get_record_ttl(record: dnslib.RR) -> int:
    if record.rtype == dnslib.QTYPE.SOA:
        if not isinstance(record.rdata, dnslib.SOA):
            raise TypeError("SOA record must contain SOA data")
        soa_minimum_ttl = record.rdata.times[4]
        return min(record.ttl, soa_minimum_ttl)
    return record.ttl

@staticmethod
def get_response_ttl(response: dnslib.DNSRecord) -> int:
    ttls = []
    for section in (response.rr, response.auth, response.ar):
        for record in section:
            if record.rtype != dnslib.QTYPE.OPT:
                ttls.append(get_record_ttl(record))
    return min(ttls, default=0)