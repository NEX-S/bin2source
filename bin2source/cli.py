from __future__ import annotations

import argparse
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="bin2source",
        description="Decompile binary to C project structure using IDA Pro headless mode",
    )
    parser.add_argument(
        "-i", "--input",
        type=Path,
        required=True,
        help="Input binary file path",
    )
    parser.add_argument(
        "-o", "--output",
        type=Path,
        required=True,
        help="Output directory path",
    )
    parser.add_argument(
        "-m", "--mode",
        choices=["rev", "pwn", "all"],
        default="all",
        help="Export mode: rev (reversing), pwn (exploitation), all (default)",
    )

    args = parser.parse_args()


    from .lib.core import export_binary

    try:
        export_binary(args.input.resolve(), args.output.resolve(), args.mode)
        return 0
    except Exception as e:
        print(f"[!] Fatal error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

