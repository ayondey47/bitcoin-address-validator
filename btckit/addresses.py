"""Bitcoin address validation: Base58Check and Bech32.

References: the Base58Check encoding used by P2PKH/P2SH addresses, and BIP-173
(Bech32) for native SegWit. Pure standard library (``hashlib`` only).
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Optional, Tuple

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58_ALPHABET)}

# Version byte -> (type, network)
_VERSIONS = {
    0x00: ("P2PKH", "mainnet"),
    0x05: ("P2SH", "mainnet"),
    0x6F: ("P2PKH", "testnet"),
    0xC4: ("P2SH", "testnet"),
}


@dataclass(frozen=True)
class AddressInfo:
    address: str
    valid: bool
    kind: Optional[str] = None      # P2PKH / P2SH / Bech32
    network: Optional[str] = None   # mainnet / testnet
    error: Optional[str] = None


class Base58Error(ValueError):
    pass


def base58check_decode(address: str) -> bytes:
    """Decode a Base58Check string and verify its 4-byte checksum.

    Returns the payload (version byte + hash). Raises ``Base58Error`` on an
    invalid character or checksum mismatch.
    """
    if not address:
        raise Base58Error("empty address")
    num = 0
    for ch in address:
        if ch not in _B58_INDEX:
            raise Base58Error(f"invalid base58 character: {ch!r}")
        num = num * 58 + _B58_INDEX[ch]

    # Convert big integer to bytes.
    full = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    # Restore leading zero bytes (each encoded as '1').
    n_leading = len(address) - len(address.lstrip("1"))
    full = b"\x00" * n_leading + full

    if len(full) < 5:
        raise Base58Error("decoded payload too short for a checksum")
    payload, checksum = full[:-4], full[-4:]
    digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if digest != checksum:
        raise Base58Error("checksum mismatch")
    return payload


# ---- Bech32 (BIP-173) ----
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values) -> int:
    generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= generators[i] if ((top >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def bech32_verify(address: str) -> Tuple[bool, Optional[str]]:
    """Verify a Bech32 address's checksum. Returns ``(ok, network)``.

    Only validates the BIP-173 checksum and HRP (``bc``/``tb``); it does not
    decode the witness program length (sufficient for address screening).
    """
    addr = address.lower()
    if any(ord(c) < 33 or ord(c) > 126 for c in address):
        return False, None
    if address.lower() != address and address.upper() != address:
        return False, None  # mixed case is invalid
    pos = addr.rfind("1")
    if pos < 1 or pos + 7 > len(addr):
        return False, None
    hrp, data_part = addr[:pos], addr[pos + 1:]
    if hrp not in ("bc", "tb"):
        return False, None
    data = []
    for c in data_part:
        if c not in _BECH32_CHARSET:
            return False, None
        data.append(_BECH32_CHARSET.index(c))
    if _bech32_polymod(_bech32_hrp_expand(hrp) + data) != 1:
        return False, None
    return True, "mainnet" if hrp == "bc" else "testnet"


def validate(address: str) -> AddressInfo:
    """Validate any Bitcoin address (Base58Check or Bech32)."""
    address = address.strip()
    if not address:
        return AddressInfo(address, False, error="empty address")

    # Bech32 first when it has the segwit prefix.
    low = address.lower()
    if low.startswith("bc1") or low.startswith("tb1"):
        ok, network = bech32_verify(address)
        if ok:
            return AddressInfo(address, True, kind="Bech32", network=network)
        return AddressInfo(address, False, kind="Bech32", error="invalid bech32 checksum")

    try:
        payload = base58check_decode(address)
    except Base58Error as exc:
        return AddressInfo(address, False, error=str(exc))

    version = payload[0]
    if version not in _VERSIONS:
        return AddressInfo(address, False, error=f"unknown version byte 0x{version:02x}")
    if len(payload) != 21:  # 1 version + 20-byte hash160
        return AddressInfo(address, False, error="unexpected payload length")
    kind, network = _VERSIONS[version]
    return AddressInfo(address, True, kind=kind, network=network)
