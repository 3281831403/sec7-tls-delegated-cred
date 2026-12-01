"""TLS delegated credential issuing, parsing and acceptance.

A credential carries an absolute lifetime in seconds, the certificate verify
algorithm the holder will use, a length prefixed public key and a detached
signature produced by the end entity certificate key over the credential
header and public key.
"""

from __future__ import annotations

import hashlib
import hmac

MAX_LIFETIME = 7 * 24 * 60 * 60
ED25519 = 0x0807
P256_SHA256 = 0x0403
CERT_ONLY = (0x0401, 0x0501, 0x0601)
KEY_SIZES = {ED25519: (32,), P256_SHA256: (65,)}
SIG_LEN = 32
_ERROR = "invalid delegated credential"


def _u16(value):
    number = int(value)
    if not 0 <= number <= 0xFFFF:
        raise ValueError(_ERROR)
    return number.to_bytes(2, "big")


def _u24(value):
    number = int(value)
    if not 0 <= number <= 0xFFFFFF:
        raise ValueError(_ERROR)
    return number.to_bytes(3, "big")


def _u32(value):
    number = int(value)
    if not 0 <= number <= 0xFFFFFFFF:
        raise ValueError(_ERROR)
    return number.to_bytes(4, "big")


def _payload(dc):
    """Bytes covered by the certificate signature.

    Covers the four byte lifetime, two byte algorithm, three byte public key
    length and the public key itself, in wire order.
    """
    key = bytes(dc["public_key"])
    return (
        _u32(dc["valid_time"])
        + _u16(dc["algorithm"])
        + _u24(len(key))
        + key
    )


def encode_credential(dc):
    """Serialise a credential, header and key before the signature."""
    body = _payload(dc)
    signature = bytes(dc.get("signature", b""))
    if len(signature) > 0xFFFF:
        raise ValueError(_ERROR)
    return body + _u16(len(signature)) + signature


def parse_credential(raw):
    """Parse a credential; every declared length must be exact.

    The layout is a four byte lifetime, two byte algorithm, three byte key
    length, the key, a two byte signature length and a fixed length signature.
    No trailing bytes are permitted and the signature must be 32 bytes.
    """
    data = bytes(raw)
    if len(data) < 9 + 2 + SIG_LEN:
        raise ValueError(_ERROR)
    valid_time = int.from_bytes(data[0:4], "big")
    algorithm = int.from_bytes(data[4:6], "big")
    key_len = int.from_bytes(data[6:9], "big")
    if key_len == 0:
        raise ValueError(_ERROR)
    pos = 9 + key_len
    # Exact framing: key, signature length field and signature must consume
    # every remaining byte, leaving no trailing margin.
    if pos + 2 + SIG_LEN != len(data):
        raise ValueError(_ERROR)
    public_key = data[9:pos]
    sig_len = int.from_bytes(data[pos : pos + 2], "big")
    if sig_len != SIG_LEN:
        raise ValueError(_ERROR)
    pos += 2
    signature = data[pos : pos + SIG_LEN]
    return {
        "valid_time": valid_time,
        "algorithm": algorithm,
        "public_key": public_key,
        "signature": signature,
    }


def max_lifetime_ok(valid_time):
    """The advertised lifetime must sit in one second .. seven days.

    Booleans are rejected even though ``bool`` subclasses ``int``; floats and
    strings are rejected as well.
    """
    if isinstance(valid_time, bool) or not isinstance(valid_time, int):
        return False
    return 1 <= valid_time <= MAX_LIFETIME


def effective_not_after(valid_time, issued_at, cert_not_after):
    """End of the credential window, never past the certificate itself."""
    return min(int(issued_at) + int(valid_time), int(cert_not_after))


def check_time_window(dc, cert, issued_at, handshake_time):
    """Return the remaining seconds, or raise when the window is closed.

    The window ends at the smaller of issued time plus lifetime and the
    certificate not after time. A handshake before the certificate not before
    time or at/past the window end is refused.
    """
    valid_time = dc["valid_time"]
    if not max_lifetime_ok(valid_time):
        raise ValueError(_ERROR)
    now = int(handshake_time)
    not_before = int(cert["not_before"])
    not_after = int(cert["not_after"])
    expiry = effective_not_after(valid_time, issued_at, not_after)
    if now < not_before or now >= expiry:
        raise ValueError(_ERROR)
    return expiry - now


def sign_credential(cert_key, dc):
    """Attach the certificate signature to a credential header."""
    key = bytes(dc["public_key"])
    algorithm = int(dc["algorithm"])
    sizes = KEY_SIZES.get(algorithm)
    if sizes is not None and len(key) not in sizes:
        raise ValueError(_ERROR)
    digest = hmac.new(bytes(cert_key), _payload(dc), hashlib.sha256).digest()
    signed = dict(dc)
    signed["signature"] = digest
    return signed


def verify_credential_signature(cert_key, dc):
    """Compare the detached signature in constant time.

    The signature is the full 32 byte HMAC-SHA256 digest over the credential
    header and public key; truncated or extended signatures never match.
    """
    signature = bytes(dc.get("signature", b""))
    if len(signature) != SIG_LEN:
        return False
    digest = hmac.new(bytes(cert_key), _payload(dc), hashlib.sha256).digest()
    return hmac.compare_digest(digest, signature)


def check_algorithm(dc, offered):
    """The credential algorithm must be offered and must not be cert only."""
    algorithm = int(dc["algorithm"])
    if algorithm in CERT_ONLY:
        return False
    return algorithm in tuple(int(item) for item in offered)


def open_delegated_credential(raw, cert, offered, issued_at, handshake_time):
    """Parse, verify, time check and algorithm check; failures keep no state.

    The four stages run in order and any failure rejects the whole credential.
    Public key, algorithm and remaining time are only written once every
    stage has passed.
    """
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "public_key": None,
        "algorithm": None,
        "ttl": None,
    }
    try:
        dc = parse_credential(raw)
    except (ValueError, TypeError):
        result["reason"] = "malformed"
        return result
    result["stage"] = "signature"
    if not verify_credential_signature(cert["key"], dc):
        result["reason"] = "signature"
        return result
    result["stage"] = "time"
    try:
        ttl = check_time_window(dc, cert, issued_at, handshake_time)
    except (ValueError, TypeError):
        result["reason"] = "time"
        return result
    result["stage"] = "algorithm"
    if not check_algorithm(dc, offered):
        result["reason"] = "algorithm"
        return result
    result["state"] = "ready"
    result["stage"] = "ready"
    result["public_key"] = dc["public_key"]
    result["algorithm"] = dc["algorithm"]
    result["ttl"] = ttl
    return result
