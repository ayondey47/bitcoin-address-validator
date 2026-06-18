# Bitcoin Address Validator

[![tests](https://github.com/ayondey47/bitcoin-address-validator/actions/workflows/tests.yml/badge.svg)](https://github.com/ayondey47/bitcoin-address-validator/actions/workflows/tests.yml)

A dependency-free Bitcoin address validator. It performs **Base58Check**
decoding with double-SHA-256 checksum verification for legacy **P2PKH**/**P2SH**
addresses, and **Bech32 (BIP-173)** checksum validation for native SegWit
(`bc1…`) addresses — then classifies the type and network.

Useful for sanitising payout/deposit fields before they reach a wallet, or for
screening addresses in compliance/AML pipelines.

## Install

Python 3.10+ standard library only (`hashlib`).

```bash
git clone https://github.com/ayondey47/bitcoin-address-validator.git
cd bitcoin-address-validator
```

## Usage

```bash
python cli.py 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
#   VALID    1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa  [P2PKH, mainnet]

python cli.py bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
#   VALID    ...  [Bech32, mainnet]

python cli.py --file addresses.txt     # one address per line
```

A tampered address fails the checksum and the CLI exits non-zero:

```
INVALID  1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNX  (checksum mismatch)
```

## Library use

```python
from btckit import validate, base58check_decode, bech32_verify

info = validate("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")
info.valid, info.kind, info.network   # True, 'P2SH', 'mainnet'

base58check_decode("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")  # 21-byte payload, or raises
bech32_verify("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")  # (True, 'mainnet')
```

Recognised version bytes: `0x00` P2PKH / `0x05` P2SH (mainnet), `0x6F` / `0xC4`
(testnet). Bech32 checks the BIP-173 checksum and `bc`/`tb` human-readable part
and rejects mixed-case input.

## Tests

```bash
python -m pytest
```

13 tests validate the Satoshi genesis P2PKH address, a known P2SH and two
BIP-173 Bech32 vectors, the 21-byte decoded payload, checksum-tamper and
invalid-character detection, Bech32 bad-checksum and mixed-case rejection, and
whitespace/empty handling.

## License

MIT — see [LICENSE](LICENSE).
