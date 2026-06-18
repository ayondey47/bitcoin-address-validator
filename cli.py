#!/usr/bin/env python3
"""Command-line interface for btckit.

    python cli.py 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
    python cli.py bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
    python cli.py --file addresses.txt
"""
import argparse

from btckit import validate


def _show(info) -> bool:
    if info.valid:
        print(f"VALID    {info.address}  [{info.kind}, {info.network}]")
        return True
    print(f"INVALID  {info.address}  ({info.error})")
    return False


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Bitcoin address validator.")
    parser.add_argument("address", nargs="?", help="address to validate")
    parser.add_argument("--file", help="validate each address (one per line)")
    args = parser.parse_args(argv)

    if args.file:
        valid = total = 0
        with open(args.file, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                total += 1
                valid += _show(validate(line))
        print(f"\n{valid}/{total} valid.")
        return 0 if valid == total else 1
    if args.address:
        return 0 if _show(validate(args.address)) else 1
    parser.error("provide an address or --file")


if __name__ == "__main__":
    raise SystemExit(main())
