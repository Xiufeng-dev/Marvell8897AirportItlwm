#!/usr/bin/env python3
"""Generate the local C wrapper for the separately licensed Marvell firmware."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path


EXPECTED_SIZE = 843_828
EXPECTED_SHA256 = "749524a74f33fb2b0cb96ca53996c3222ceb3ba5268d2ab383df5c90fb14d808"


def generate(firmware_path: Path, output_path: Path) -> None:
    firmware = firmware_path.read_bytes()
    digest = hashlib.sha256(firmware).hexdigest()
    if len(firmware) != EXPECTED_SIZE or digest != EXPECTED_SHA256:
        raise SystemExit(
            f"Unexpected firmware input: size={len(firmware)}, sha256={digest}"
        )

    lines = [
        f"/* Generated from pcie8897_uapsta.bin ({len(firmware)} bytes). Do not edit. */",
        "#include <stdint.h>",
        "",
        "extern const unsigned char kMw8897Fw[];",
        "extern const unsigned long kMw8897FwLen;",
        "",
        "const unsigned char kMw8897Fw[] = {",
    ]
    for offset in range(0, len(firmware), 16):
        row = firmware[offset : offset + 16]
        lines.append("    " + ",".join(f"0x{byte:02x}" for byte in row) + ",")
    lines.extend(
        [
            "};",
            "",
            f"const unsigned long kMw8897FwLen = {len(firmware)};",
        ]
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(("\n".join(lines) + "\n").encode("ascii"))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", type=Path, help="pcie8897_uapsta.bin")
    parser.add_argument("output", type=Path, help="local generated FwImage.cpp path")
    args = parser.parse_args()
    generate(args.firmware, args.output)


if __name__ == "__main__":
    main()
