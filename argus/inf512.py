"""inf512-v1 — 512-bit key material encryption (Python port).

Python port of the inf512-v1 reference (`InfinitumCorp/infinitum-crypto`,
branch ``feat/inf512-v1``, vendored under ``third_party/inf512-v1/``) built on
the ``cryptography`` package. It reproduces every known-answer vector in
``third_party/inf512-v1/inf512-v1.json`` byte-for-byte.

**There is no "AES-512".** inf512-v1 means *512-bit key material*: a 512-bit
master key, AES-256-GCM, AES-256-XTS (which consumes a 512-bit key as two
256-bit halves), HKDF-SHA-512 and HMAC-SHA-512.

Envelope (FROZEN)::

    "INF5" | version=1 | alg | kdf=1 | flags=0 | salt(32) | nonce(12)/tweak(16) | ciphertext | tag(16)/mac(64)

alg 1 = AES-256-GCM, alg 2 = AES-256-XTS + HMAC-SHA-512.
"""

from __future__ import annotations

import base64
import hmac
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:  # Argon2id ships with cryptography >= 42
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

    _HAVE_ARGON2 = True
except ImportError:  # pragma: no cover - depends on installed version
    _HAVE_ARGON2 = False

# --- Frozen envelope layout (mirrors third_party/inf512-v1 vectors) ---------

MAGIC = b"INF5"
VERSION = 1
ALG_GCM = 1
ALG_XTS = 2
KDF_HKDF_SHA512 = 1
HEADER_LEN = 8
SALT_LEN = 32
GCM_NONCE_LEN = 12
GCM_TAG_LEN = 16
XTS_TWEAK_LEN = 16
XTS_MIN_LEN = 16
MAC_LEN = 64
MASTER_LEN = 64
FORMAT_ID = "inf512-v1"
XTS_KEY_LEN = 64  # two 256-bit halves


class Inf5Error(Exception):
    """Raised for malformed envelopes or failed authentication."""


def header(alg: int) -> bytes:
    """8-byte envelope header."""
    return MAGIC + bytes([VERSION, alg, KDF_HKDF_SHA512, 0])


def info_string(product: str, purpose: str, id_: str) -> str:
    """info = "inf512-v1|<product>|<purpose>|<id>" """
    for part in (product, purpose, id_):
        if "|" in part:
            raise ValueError("info components must not contain '|'")
    return f"{FORMAT_ID}|{product}|{purpose}|{id_}"


def parse_header(blob: bytes) -> dict:
    """Validate the frozen 8-byte header; return {'alg': int}."""
    if len(blob) < HEADER_LEN:
        raise Inf5Error("short envelope")
    if blob[:4] != MAGIC:
        raise Inf5Error("bad magic")
    if blob[4] != VERSION:
        raise Inf5Error("unsupported version")
    if blob[6] != KDF_HKDF_SHA512 or blob[7] != 0:
        raise Inf5Error("unsupported kdf/flags")
    if blob[5] not in (ALG_GCM, ALG_XTS):
        raise Inf5Error("unsupported alg")
    return {"alg": blob[5]}


# --- Primitives --------------------------------------------------------------


def sha512(data: bytes) -> bytes:
    digest = hashes.Hash(hashes.SHA512())
    digest.update(data)
    return digest.finalize()


def hmac_sha512(key: bytes, data: bytes) -> bytes:
    h = hmac.new(key, data, "sha512")
    return h.digest()


def hkdf_sha512(ikm: bytes, salt: bytes, info: str, length: int) -> bytes:
    kdf = HKDF(algorithm=hashes.SHA512(), length=length, salt=salt, info=info.encode("utf-8"))
    return kdf.derive(ikm)


def random_master() -> bytes:
    """64 random bytes — one per user/org/device. Store outside git."""
    return secrets.token_bytes(MASTER_LEN)


def ct_equal(a: bytes, b: bytes) -> bool:
    return len(a) == len(b) and hmac.compare_digest(a, b)


def check_master(master: bytes) -> None:
    if len(master) != MASTER_LEN:
        raise Inf5Error("master key must be 64 bytes")


# --- GCM (records, messages, tokens, config) ---------------------------------


def _gcm_derive_key(master: bytes, salt: bytes, info: str) -> bytes:
    return hkdf_sha512(master, salt, info, 32)


def seal_gcm(master: bytes, info: str, plaintext: bytes, *, salt: bytes | None = None,
             nonce: bytes | None = None) -> bytes:
    """AES-256-GCM envelope. AAD = header || utf8(info)."""
    check_master(master)
    salt = salt if salt is not None else secrets.token_bytes(SALT_LEN)
    nonce = nonce if nonce is not None else secrets.token_bytes(GCM_NONCE_LEN)
    if len(salt) != SALT_LEN:
        raise Inf5Error(f"salt must be {SALT_LEN} bytes")
    if len(nonce) != GCM_NONCE_LEN:
        raise Inf5Error(f"nonce must be {GCM_NONCE_LEN} bytes")
    head = header(ALG_GCM)
    key = _gcm_derive_key(master, salt, info)
    ct = AESGCM(key).encrypt(nonce, plaintext, head + info.encode("utf-8"))
    return head + salt + nonce + ct


def open_gcm(master: bytes, info: str, envelope: bytes) -> bytes:
    check_master(master)
    parsed = parse_header(envelope)
    if parsed["alg"] != ALG_GCM:
        raise Inf5Error("not a GCM envelope")
    min_len = HEADER_LEN + SALT_LEN + GCM_NONCE_LEN + GCM_TAG_LEN
    if len(envelope) < min_len:
        raise Inf5Error("short envelope")
    offset = HEADER_LEN
    salt = envelope[offset:offset + SALT_LEN]
    offset += SALT_LEN
    nonce = envelope[offset:offset + GCM_NONCE_LEN]
    offset += GCM_NONCE_LEN
    body = envelope[offset:]
    ciphertext, tag = body[:-GCM_TAG_LEN], body[-GCM_TAG_LEN:]
    key = _gcm_derive_key(master, salt, info)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext + tag, envelope[:HEADER_LEN] + info.encode("utf-8"))
    except InvalidTag:
        raise Inf5Error("authentication failed") from None


# --- XTS + HMAC (files, volumes, local DBs; plaintext >= 16 bytes) -----------


def assert_xts_halves_differ(key: bytes) -> None:
    if len(key) != XTS_KEY_LEN:
        raise Inf5Error("XTS key must be 64 bytes")
    if ct_equal(key[:32], key[32:]):
        raise Inf5Error("XTS key halves are equal")


def tweak_from_sector(sector: int) -> bytes:
    """16-byte little-endian tweak from a sector/offset number (IEEE 1619)."""
    sector &= (1 << 128) - 1
    return sector.to_bytes(16, "little")


def xts_raw(key: bytes, tweak: bytes, data: bytes, encrypt: bool) -> bytes:
    """Plain AES-256-XTS over data (min 16 bytes, any length above that)."""
    assert_xts_halves_differ(key)
    if len(tweak) != XTS_TWEAK_LEN:
        raise Inf5Error("tweak must be 16 bytes")
    if len(data) < XTS_MIN_LEN:
        raise Inf5Error("XTS needs >= 16 bytes")
    mode = modes.XTS(tweak)
    cipher = Cipher(algorithms.AES(key), mode)
    enc, dec = cipher.encryptor(), cipher.decryptor()
    op = enc if encrypt else dec
    out = op.update(data) + op.finalize()
    del enc, dec
    return out


def seal_xts(master: bytes, info: str, plaintext: bytes, tweak: bytes, *,
             salt: bytes | None = None) -> bytes:
    """XTS envelope: header | salt | tweak | ct | HMAC-SHA-512 over the rest."""
    check_master(master)
    salt = salt if salt is not None else secrets.token_bytes(SALT_LEN)
    if len(salt) != SALT_LEN:
        raise Inf5Error(f"salt must be {SALT_LEN} bytes")
    okm = hkdf_sha512(master, salt, info, 128)
    head = header(ALG_XTS)
    ct = xts_raw(okm[:64], tweak, plaintext, True)
    body = head + salt + tweak + ct
    mac = hmac_sha512(okm[64:], body + info.encode("utf-8"))
    return body + mac


def open_xts(master: bytes, info: str, envelope: bytes) -> bytes:
    """Verify HMAC-SHA-512 (constant time) BEFORE decryption, then decrypt."""
    check_master(master)
    parsed = parse_header(envelope)
    if parsed["alg"] != ALG_XTS:
        raise Inf5Error("not an XTS envelope")
    min_len = HEADER_LEN + SALT_LEN + XTS_TWEAK_LEN + XTS_MIN_LEN + MAC_LEN
    if len(envelope) < min_len:
        raise Inf5Error("short envelope")
    salt = envelope[HEADER_LEN:HEADER_LEN + SALT_LEN]
    okm = hkdf_sha512(master, salt, info, 128)
    body = envelope[:-MAC_LEN]
    want = hmac_sha512(okm[64:], body + info.encode("utf-8"))
    if not ct_equal(want, envelope[-MAC_LEN:]):
        raise Inf5Error("authentication failed")
    tweak_at = HEADER_LEN + SALT_LEN
    return xts_raw(okm[:64], body[tweak_at:tweak_at + 16], body[tweak_at + 16:], False)


# --- Argon2id (password -> 64-byte master via HKDF-SHA-512) ------------------


def argon2id_master(password: bytes, salt: bytes, info: str, *,
                    memory_kib: int = 65536, passes: int = 3, parallelism: int = 1) -> bytes:
    """Argon2id (RFC 9106), then HKDF-SHA-512 to a 64-byte master."""
    if not _HAVE_ARGON2:  # pragma: no cover
        raise Inf5Error("Argon2id requires cryptography >= 42")
    if len(salt) < 16:
        raise Inf5Error("salt must be >= 16 bytes")
    kdf = Argon2id(salt=salt, length=64, iterations=passes, lanes=parallelism,
                   memory_cost=memory_kib)
    tag = kdf.derive(password)
    return hkdf_sha512(tag, salt, info, MASTER_LEN)


# --- Migration ---------------------------------------------------------------


def is_inf5_envelope(blob: bytes) -> bool:
    try:
        parse_header(blob)
        return True
    except Inf5Error:
        return False


def migrate_to_gcm(master: bytes, info: str, data: bytes) -> bytes:
    """Wrap legacy/plaintext data: returns data if already INF5, else seals it.

    Only call this on data you know is legacy — plaintext that happens to
    begin with a valid 8-byte INF5 header would be returned untouched.
    """
    if is_inf5_envelope(data):
        return data
    return seal_gcm(master, info, data)


# --- Master key from environment ---------------------------------------------

MASTER_KEY_ENV = "INF512_MASTER_KEY"


def master_from_env(env_var: str = MASTER_KEY_ENV) -> bytes | None:
    """Read the 64-byte master key from the environment (hex or base64).

    Returns None when unset/empty (callers fall back to plaintext).
    Raises ValueError on a configured-but-invalid key.
    """
    raw = os.environ.get(env_var)
    if not raw or not raw.strip():
        return None
    text = raw.strip()
    candidates = []
    if len(text) == 2 * MASTER_LEN:
        candidates.append(bytes.fromhex(text))  # may raise ValueError
    if not candidates:
        cleaned = text.replace("-", "+").replace("_", "/")
        pad = "=" * (-len(cleaned) % 4)
        candidates.append(base64.b64decode(cleaned + pad, validate=True))
    for candidate in candidates:
        if len(candidate) == MASTER_LEN:
            return candidate
    raise ValueError(
        f"{env_var} must decode to {MASTER_LEN} bytes of key material "
        f"(got {len(candidates[0])})"
    )


def encode_master(master: bytes) -> str:
    """Hex encoding used for documentation/examples (never commit a real key)."""
    check_master(master)
    return master.hex()


def generate_master_env_value() -> str:
    """Generate a fresh master and return its env-ready hex form."""
    return encode_master(random_master())
