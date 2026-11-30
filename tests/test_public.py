"""Public smoke tests for delegated credential handling."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from dlegcred import (
    ED25519,
    P256_SHA256,
    check_algorithm,
    check_time_window,
    effective_not_after,
    encode_credential,
    max_lifetime_ok,
    open_delegated_credential,
    parse_credential,
    sign_credential,
    verify_credential_signature,
)

CERT_KEY = b"cert-key-0001"
CERT = {"not_before": 1000, "not_after": 5000, "key": CERT_KEY}
KEY = b"\x31" * 32
DC = {"valid_time": 600, "algorithm": ED25519, "public_key": KEY}


def ref_payload(valid_time: int, algorithm: int, key: bytes) -> bytes:
    return (
        valid_time.to_bytes(4, "big")
        + algorithm.to_bytes(2, "big")
        + len(key).to_bytes(3, "big")
        + key
    )


def ref_credential(valid_time=600, algorithm=ED25519, key=KEY, signature=None) -> bytes:
    body = ref_payload(valid_time, algorithm, key)
    sig = (
        signature
        if signature is not None
        else hmac.new(CERT_KEY, body, hashlib.sha256).digest()
    )
    return body + len(sig).to_bytes(2, "big") + sig


def test_credential_framing_round_trip() -> None:
    raw = encode_credential(
        {"valid_time": 604800, "algorithm": ED25519, "public_key": KEY, "signature": b"\x00" * 32}
    )
    assert raw == ref_credential(604800, ED25519, KEY, b"\x00" * 32)
    parsed = parse_credential(raw)
    assert parsed["valid_time"] == 604800
    assert parsed["algorithm"] == ED25519
    assert parsed["public_key"] == KEY
    with pytest.raises(ValueError):
        parse_credential(raw + b"\x00")
    with pytest.raises(ValueError):
        parse_credential(ref_credential(signature=b"\x00" * 16))


def test_signature_covers_the_credential_header() -> None:
    signed = sign_credential(CERT_KEY, DC)
    assert signed["signature"] == hmac.new(
        CERT_KEY, ref_payload(600, ED25519, KEY), hashlib.sha256
    ).digest()
    assert verify_credential_signature(CERT_KEY, signed) is True
    assert verify_credential_signature(CERT_KEY, dict(signed, valid_time=601)) is False
    assert verify_credential_signature(CERT_KEY, dict(signed, algorithm=P256_SHA256)) is False
    assert verify_credential_signature(b"other", signed) is False


def test_lifetime_bounds_are_one_second_to_seven_days() -> None:
    assert max_lifetime_ok(1) is True
    assert max_lifetime_ok(604800) is True
    assert max_lifetime_ok(0) is False
    assert max_lifetime_ok(604801) is False
    assert max_lifetime_ok(True) is False
    assert max_lifetime_ok("600") is False
    assert max_lifetime_ok(600.0) is False


def test_window_is_capped_by_the_credential_lifetime() -> None:
    assert effective_not_after(600, 1000, 5000) == 1600
    assert effective_not_after(9000, 1000, 5000) == 5000
    assert check_time_window(DC, CERT, 1000, 1599) == 1
    with pytest.raises(ValueError):
        check_time_window(DC, CERT, 1000, 1600)
    with pytest.raises(ValueError):
        check_time_window(DC, CERT, 1000, 999)


def test_algorithm_policy_and_pipeline_rollback() -> None:
    assert check_algorithm(DC, (ED25519, P256_SHA256)) is True
    assert check_algorithm(dict(DC, algorithm=0x0401), (0x0401, ED25519)) is False
    assert check_algorithm(DC, (P256_SHA256,)) is False
    signed = sign_credential(CERT_KEY, DC)
    ready = open_delegated_credential(
        encode_credential(signed), CERT, (ED25519,), 1000, 1200
    )
    assert ready["state"] == "ready"
    assert ready["ttl"] == 400
    assert ready["public_key"] == KEY
    cert_only = sign_credential(CERT_KEY, dict(DC, algorithm=0x0401))
    rejected = open_delegated_credential(
        encode_credential(cert_only), CERT, (0x0401, ED25519), 1000, 1200
    )
    assert rejected["state"] == "rejected"
    assert rejected["reason"] == "algorithm"
    assert rejected["public_key"] is None
    assert rejected["ttl"] is None