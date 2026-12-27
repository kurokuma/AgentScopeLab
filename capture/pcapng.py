import struct

SECTION = 0x0A0D0D0A
PACKETS = {2, 3, 6}
MAX_BLOCK = 4 * 1024 * 1024


def blocks(path):
    order = None
    with path.open("rb") as source:
        while header := source.read(8):
            if len(header) != 8:
                raise ValueError("short PCAPNG block header")
            first = header[:4]
            prefix = b""
            if first == b"\x0a\x0d\x0d\x0a":
                prefix = source.read(4)
                order = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(prefix)
            if order is None:
                raise ValueError("missing PCAPNG section")
            kind, size = struct.unpack(order + "II", header)
            if size < 12 + len(prefix) or size > MAX_BLOCK or size % 4:
                raise ValueError("invalid PCAPNG block size")
            rest = source.read(size - 8 - len(prefix))
            if len(rest) != size - 8 - len(prefix) or struct.unpack(order + "I", rest[-4:])[0] != size:
                raise ValueError("incomplete PCAPNG block")
            yield kind, header + prefix + rest


def frame_count(path):
    return sum(kind in PACKETS for kind, _ in blocks(path))


def copy_frames(source, destination, selected):
    local_number = 0
    for kind, block in blocks(source):
        if kind in PACKETS:
            local_number += 1
            if local_number in selected:
                destination.write(block)
        elif kind in (SECTION, 1):
            destination.write(block)
