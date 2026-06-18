"""btckit — dependency-free Bitcoin address validation.

Base58Check decoding with double-SHA-256 checksum verification, plus Bech32
(BIP-173) checksum validation for native SegWit addresses. Classifies an
address as P2PKH, P2SH, or Bech32 and reports its network.
"""
from .addresses import (
    validate,
    base58check_decode,
    bech32_verify,
    AddressInfo,
)

__all__ = ["validate", "base58check_decode", "bech32_verify", "AddressInfo"]
