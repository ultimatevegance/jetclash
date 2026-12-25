#!/usr/bin/env python3
"""Build a deterministic sing-geoip MMDB from the pinned v2fly GeoIPList."""

from array import array
import argparse
import hashlib
from pathlib import Path


DAT_SHA = "abfb82e23d03573848fd58c2504813a95ad409abec6e2b234f287a69bae54579"


def groups(data):
    """Accept only the release's GeoIPList wire layout; reject extra fields."""
    pos = 0
    while pos < len(data):
        if data[pos] != 10:
            raise ValueError("Expected GeoIP entry")
        pos += 1
        size = 0
        for shift in range(0, 35, 7):
            if pos >= len(data):
                raise ValueError("Truncated GeoIP entry")
            byte = data[pos]
            pos += 1
            size |= (byte & 127) << shift
            if byte < 128:
                break
        else:
            raise ValueError("Invalid GeoIP size")
        end = pos + size
        if end > len(data) or size < 3 or data[pos] != 10 or data[pos+1] + 2 >= size:
            raise ValueError("Invalid GeoIP entry")
        start = pos + 2 + data[pos+1]
        yield data[pos+2:start].decode("ascii").lower(), data[start:end]
        pos = end


def networks(data):
    pos = 0
    while pos < len(data):
        if pos + 4 > len(data):
            raise ValueError("Truncated CIDR")
        length = data[pos+3]
        end = pos + 4 + length
        # CIDR { bytes ip = 1; uint32 prefix = 2; } inside repeated field 2.
        if (length not in (4, 16) or end + 2 > len(data) or
                data[pos:pos+3] != bytes((18, length + 4 + (data[end+1] == 128), 10))
                or data[end] != 16):
            raise ValueError("Invalid CIDR")
        prefix = data[end+1]
        addr = int.from_bytes(data[pos+4:end], "big")
        pos = end + 2
        if prefix == 128:
            if data[pos:pos+1] != b"\x01":
                raise ValueError("Invalid /128")
            pos += 1
        width = length * 8
        if not 0 < prefix <= width or addr & ((1 << (width - prefix)) - 1):
            raise ValueError("Invalid CIDR prefix")
        yield width, addr, prefix


def text(value):
    raw = value.encode("ascii")
    if len(raw) > 28:
        raise ValueError("Expected short MMDB string")
    return bytes([64 + len(raw)]) + raw


def metadata(count):
    # MaxMind DB v2: map, UTF-8 keys, typed values. Fixed release time (UTC).
    fields = {
        "binary_format_major_version": b"\xa1\x02",
        "binary_format_minor_version": b"\xa0",
        "build_epoch": b"\x04\x02" + (1796452560).to_bytes(4, "big"),
        "database_type": text("sing-geoip"),
        "description": b"\xe1" + text("en") + text("DB-IP Lite via v2fly/geoip"),
        "ip_version": b"\xa1\x06",
        "languages": b"\x01\x04" + text("en"),
        "node_count": b"\xc4" + count.to_bytes(4, "big"),
        "record_size": b"\xa1\x18",
    }
    return b"\xab\xcd\xefMaxMind.com\xe9" + b"".join(text(k) + v for k, v in fields.items())


def build(data):
    # Two child pointers per node. Zero denotes no match, negatives encode
    # country IDs. Keep the IPv4 tree separate until linked.
    tree = array("i", [0, 0, 0, 0])
    codes = {}

    def branch(node, address, width, depth):
        for bit in range(width - 1, width - depth - 1, -1):
            slot = 2 * node + ((address >> bit) & 1)
            node = tree[slot]
            if node < 0:
                raise ValueError("Overlapping GeoIP prefixes")
            if not node:
                node = len(tree) // 2
                tree.extend((0, 0))
                tree[slot] = node
        return node

    def assign(slot, value, private):
        child = tree[slot]
        if child and not private:
            raise ValueError("Overlapping GeoIP prefixes")
        if child > 0:
            # PRIVATE covers some more specific DB-IP ranges (e.g. ZZ).
            assign(child * 2, value, True)
            assign(child * 2 + 1, value, True)
        else:
            tree[slot] = value

    for code, block in sorted(groups(data), key=lambda item: item[0] == "private"):
        if code == "test":  # Duplicate of PRIVATE's 127.0.0.0/8.
            continue
        value = -len(codes) - 1
        codes[value] = code
        for width, addr, prefix in networks(block):
            # :: and ::1 share IPv4's zero path, already PRIVATE via 0/8.
            if code == "private" and (width, addr, prefix) == (128, 0, 127):
                continue
            node = branch(int(width == 32), addr, width, prefix - 1)
            assign(node * 2 + ((addr >> (width - prefix)) & 1), value, code == "private")

    # MMDB readers start IPv4 at ::/96. Also support mapped ::ffff:0:0/96.
    for high in (0, 65535):
        node = branch(0, high, 96, 95)
        slot = node * 2 + (high & 1)
        if tree[slot]:
            raise ValueError("IPv6 range conflicts with IPv4 alias")
        tree[slot] = 1
    count = len(tree) // 2
    # Emit only referenced records: PRIVATE can completely mask a code.
    records = bytearray(16)
    pointers = {0: count}
    for value in sorted({v for v in tree if v < 0}, reverse=True):
        pointers[value] = count + len(records)
        records.extend(text(codes[value]))
    if count + len(records) >= 1 << 24:
        raise ValueError("Database exceeds 24-bit record size")
    result = bytearray()
    for link in tree:
        result.extend((link if link > 0 else pointers[link]).to_bytes(3, "big"))
    return bytes(result + records + metadata(count))


def convert(data):
    if hashlib.sha256(data).hexdigest() != DAT_SHA:
        raise ValueError("Unexpected v2fly GeoIP SHA-256")
    return build(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dat", type=Path)
    parser.add_argument("mmdb", type=Path)
    args = parser.parse_args()
    args.mmdb.write_bytes(convert(args.dat.read_bytes()))
