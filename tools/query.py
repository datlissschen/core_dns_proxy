import argparse
import time

import dnslib

"""Small DNS client for testing, e.g.: uv run python tools/query.py example.com --tcp"""

parser = argparse.ArgumentParser()
parser.add_argument("name")
parser.add_argument("type", nargs="?", default="A")
parser.add_argument("--tcp", action="store_true")
parser.add_argument("--server", default="127.0.0.1")
parser.add_argument("--port", type=int, default=5300)
args = parser.parse_args()

start = time.monotonic()
question = dnslib.DNSRecord.question(args.name, args.type.upper())
try:
    raw = question.send(args.server, args.port, tcp=args.tcp, timeout=15, ipv6=":" in args.server)
except OSError as error:
    raise SystemExit(f"No answer from {args.server}:{args.port}: {error!r}")

print(dnslib.DNSRecord.parse(raw))
print(f";; {'TCP' if args.tcp else 'UDP'}, {len(raw)} bytes, {time.monotonic() - start:.2f} s")