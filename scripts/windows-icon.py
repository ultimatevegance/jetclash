"""Generate JetClash.ico with resvg 0.51.0, or verify it and the linked PE.

    python scripts/windows-icon.py
    python scripts/windows-icon.py --check
    python scripts/windows-icon.py --exe target/release/jetclash.exe

--exe alone compares against the checked-in ICO without requiring resvg.
"""

import argparse
from pathlib import Path
import struct
import subprocess


ROOT = Path(__file__).resolve().parents[1]
MARK = ROOT / "assets/mark.svg"
ICON = ROOT / "packaging/JetClash.ico"
SIZES = (16, 24, 32, 48, 64, 128, 256)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def render():
    return [subprocess.check_output(
        ["resvg", "--skip-system-fonts", "-w", str(size), MARK, "-c"]
    ) for size in SIZES]


def encode(images):
    directory = bytearray(struct.pack("<HHH", 0, 1, len(SIZES)))
    offset = 6 + 16 * len(SIZES)
    for size, png in zip(SIZES, images, strict=True):
        header = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" + struct.pack(">IIBB", size, size, 8, 6)
        require(png.startswith(header), f"Expected {size}px RGBA PNG")
        directory.extend(struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0,
                                     1, 32, len(png), offset))
        offset += len(png)
    return bytes(directory) + b"".join(images)


def verify_exe(path):
    """Read the PE32+ resource tree without loading or running the binary."""
    try:
        check_resources(ICON.read_bytes(), path.read_bytes())
    except struct.error as error:
        raise ValueError("Truncated Windows icon resource data") from error


def check_resources(ico, pe):
    images = []
    group = bytearray(ico[:6])
    for i in range(len(SIZES)):
        pos = 6 + i * 16
        length, offset = struct.unpack_from("<II", ico, pos + 8)
        images.append(ico[offset:offset + length])
        group.extend(ico[pos:pos + 12] + struct.pack("<H", i + 1))
    require(encode(images) == ico, "Invalid ICO directory or trailing bytes")

    header, = struct.unpack_from("<I", pe, 60)
    require(pe[:2] == b"MZ" and pe[header:header + 4] == b"PE\0\0", "Expected PE")
    count, = struct.unpack_from("<H", pe, header + 6)
    optional_size, = struct.unpack_from("<H", pe, header + 20)
    optional = header + 24
    require(optional_size >= 136 and pe[optional:optional + 2] == b"\x0b\x02"
            and struct.unpack_from("<I", pe, optional + 108)[0] >= 3, "Expected PE32+ resources")
    root, size = struct.unpack_from("<II", pe, optional + 128)
    sections = optional + optional_size

    def read_rva(address, length):
        for i in range(count):
            base, raw_size, raw = struct.unpack_from("<III", pe, sections + i * 40 + 12)
            delta = address - base
            if 0 <= delta and delta + length <= raw_size and raw + delta + length <= len(pe):
                return pe[raw + delta:raw + delta + length]
        raise ValueError("Invalid resource RVA")

    tree = read_rva(root, size)

    def entries(offset):
        named, ids = struct.unpack_from("<HH", tree, offset + 12)
        return [struct.unpack_from("<II", tree, offset + 16 + i * 8)
                for i in range(named + ids)]

    types = dict(entries(0))
    for kind, expected in ((14, [group]), (3, images)):
        directory = types.get(kind, 0)
        require(directory >> 31, f"Missing icon resource type {kind}")
        icons = entries(directory & 0x7fffffff)
        require(len(icons) == len(expected), f"Unexpected icon count for type {kind}")
        for ordinal, ((resource_id, child), data) in enumerate(zip(icons, expected), 1):
            require(resource_id == ordinal and child >> 31, f"Expected resource {kind}/{ordinal}")
            languages = entries(child & 0x7fffffff)
            require(len(languages) == 1 and languages[0][0] == 0, "Expected neutral language")
            address, length = struct.unpack_from("<II", tree, languages[0][1])
            require(read_rva(address, length) == data, f"Icon mismatch: {kind}/{ordinal}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare ICO with fresh renders")
    parser.add_argument("--exe", type=Path, help="verify embedded Windows icon resources")
    args = parser.parse_args()
    if args.check:
        require(ICON.read_bytes() == encode(render()), "Regenerate packaging/JetClash.ico")
    if args.exe:
        verify_exe(args.exe)
    elif not args.check:
        ICON.write_bytes(encode(render()))
