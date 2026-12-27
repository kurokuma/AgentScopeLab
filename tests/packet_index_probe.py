"""Offline decoder fixture. It writes two synthetic files and sends no traffic."""

import sqlite3
import struct
import tempfile
from pathlib import Path

from capture.indexer import analyze, supported_fields


def block(kind, contents):
    size = 12 + len(contents)
    return struct.pack("<II", kind, size) + contents + struct.pack("<I", size)


def main():
    section = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    interface = block(1, struct.pack("<HHI", 1, 0, 65535))
    packet = block(6, struct.pack("<IIIII", 0, 0, 1_000_000, 64, 64) + bytes(64))
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        first = root / "capture_00001_20261225172000.pcapng"
        second = root / "capture_00002_20261225172002.pcapng"
        first.write_bytes(section + interface + packet[:-3])
        second.write_bytes(section + interface + packet)
        files = [{"name": item.name, "bytes": item.stat().st_size} for item in (first, second)]
        destination = root / "index.sqlite"
        result = analyze(root, {"files": files}, destination, supported_fields())
        assert result["frames"] == 1 and result["excluded_file_ids"] == [1], result
        with sqlite3.connect(destination) as index:
            assert index.execute("SELECT file, local_frame FROM frames").fetchall() == [(2, 1)]
            assert index.execute("SELECT ordinal, availability FROM files ORDER BY ordinal").fetchall() == [
                (1, "unavailable"), (2, "indexed"),
            ]
    print("Offline decoder retained original file/frame IDs after a truncated segment")


if __name__ == "__main__":
    main()
