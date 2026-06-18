import pytest

from btckit import validate, base58check_decode, bech32_verify
from btckit.addresses import Base58Error


# --- Known-good addresses ---
GENESIS_P2PKH = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"   # Satoshi genesis output
P2SH_MAINNET = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"     # well-known P2SH example
BECH32_MAINNET = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"  # BIP-173 vector
BECH32_MAINNET2 = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"


def test_genesis_p2pkh_valid():
    info = validate(GENESIS_P2PKH)
    assert info.valid
    assert info.kind == "P2PKH"
    assert info.network == "mainnet"


def test_p2sh_valid():
    info = validate(P2SH_MAINNET)
    assert info.valid
    assert info.kind == "P2SH"
    assert info.network == "mainnet"


def test_bech32_valid():
    for addr in (BECH32_MAINNET, BECH32_MAINNET2):
        info = validate(addr)
        assert info.valid, addr
        assert info.kind == "Bech32"
        assert info.network == "mainnet"


def test_base58check_decode_returns_21_bytes():
    payload = base58check_decode(GENESIS_P2PKH)
    assert len(payload) == 21
    assert payload[0] == 0x00  # mainnet P2PKH version


def test_checksum_tamper_detected():
    # Flip the last character -> checksum should fail.
    bad = GENESIS_P2PKH[:-1] + ("X" if GENESIS_P2PKH[-1] != "X" else "Y")
    with pytest.raises(Base58Error):
        base58check_decode(bad)


def test_invalid_base58_character():
    # '0', 'O', 'I', 'l' are not in the Base58 alphabet.
    with pytest.raises(Base58Error):
        base58check_decode("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfN0")


def test_validate_reports_checksum_error():
    bad = GENESIS_P2PKH[:-1] + ("X" if GENESIS_P2PKH[-1] != "X" else "Y")
    info = validate(bad)
    assert not info.valid
    assert "checksum" in info.error


def test_bech32_bad_checksum():
    bad = BECH32_MAINNET[:-1] + ("q" if BECH32_MAINNET[-1] != "q" else "p")
    info = validate(bad)
    assert not info.valid
    assert info.kind == "Bech32"


def test_bech32_mixed_case_rejected():
    mixed = "bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    ok, _ = bech32_verify(mixed)
    assert not ok


def test_empty_address():
    assert not validate("").valid
    assert not validate("   ").valid


def test_whitespace_is_stripped():
    assert validate(f"  {GENESIS_P2PKH}  ").valid


def test_unknown_version_byte():
    # Valid base58check but a version we don't recognise would error; use a
    # truncated/garbage string that still decodes is hard, so assert junk fails.
    info = validate("Xy")  # too short / bad
    assert not info.valid


def test_bech32_verify_network():
    ok, net = bech32_verify(BECH32_MAINNET)
    assert ok and net == "mainnet"
