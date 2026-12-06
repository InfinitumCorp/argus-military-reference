# Security: inf512-v1 encryption in ARGUS MIL (reference)

**There is no "AES-512".** inf512-v1 means *512-bit key material*: a 512-bit master
key, AES-256-GCM, AES-256-XTS (which consumes a 512-bit key as two 256-bit halves),
HKDF-SHA-512 and HMAC-SHA-512. This repo implements inf512-v1 in Python and applies it
to the data the product persists at rest.

## What is covered

| Data | Where | Envelope |
|---|---|---|
| Edge-store pictures | `edge_store/picture_*.json` via `argus/edge_store.py` | INF5 GCM (`argus/encrypted_store.py`) |
| Firmament provenance ledger exports | `edge_store/provenance_*.json` | INF5 GCM |
| Final pipeline picture | `argus_picture.json` written by `main.py` | INF5 GCM |

The Python implementation lives in `argus/inf512.py`. It is a port of the frozen
reference in `InfinitumCorp/infinitum-crypto` (vendored vectors + docs under
`third_party/inf512-v1/`, upstream commit recorded in `third_party/UPSTREAM.md`) and
reproduces every known-answer vector byte-for-byte. A cross-language parity test
(`tests/test_inf512.py::NodeParityTests`) shells out to `node` on the TypeScript
reference and requires identical envelope bytes on both random and vector payloads.

- Records/files: AES-256-GCM, fresh 96-bit nonce per envelope, salt per envelope,
  AAD = 8-byte header ‖ utf8(info).
- Subkeys: HKDF-SHA-512(master, salt, info); `info = "inf512-v1|<product>|<purpose>|<id>"`
  with the record id bound in (e.g. `inf512-v1|argus-mil|edge-picture|picture-20261206T…Z`),
  so envelopes are not interchangeable between records or purposes.
- XTS+HMAC (`seal_xts`/`open_xts`, AES-256-XTS with a 512-bit key plus HMAC-SHA-512
  verified before decryption) is implemented and vector-tested for sector-shaped local
  stores ≥ 16 bytes. The JSON documents this product writes are one-shot small files,
  so the persistence layer uses GCM; nothing here fakes XTS where it does not apply.
- Password-derived keys: Argon2id → HKDF-SHA-512 to a 64-byte master
  (`argon2id_master`), covered by vectors.

## Master key handling

- 64 random bytes, from the environment variable `INF512_MASTER_KEY`
  (hex or base64), read by `master_from_env()`. One per device/user/org.
- Generate with `python -c "from argus.inf512 import generate_master_env_value; print(generate_master_env_value())"`.
  Store it in the platform keystore / secret manager. **Never commit it** — no key
  material lives in this repository; tests derive keys at runtime.
- Rotation: re-seal by reading with the old master and writing with the new one
  (`EncryptedJsonStore.write` after constructing the store with the new key). There is
  no automated rotation tooling yet.
- If `INF512_MASTER_KEY` is unset, files are written exactly as before (plaintext)
  and one warning is logged per purpose — no behaviour change beyond the warning.

## Migration

Legacy plaintext files are handled transparently:

- Reads accept both plaintext and INF5 envelopes (`EncryptedJsonStore.read`,
  `EdgeStore.load_picture`). Plaintext that begins with a valid 8-byte INF5 header
  would be misread as an envelope — only ever true for data written by this library;
  call migration only on data you know is legacy.
- `EncryptedJsonStore.migrate_file(path, purpose, record_id)` re-seals a plaintext
  file in place via `migrate_to_gcm`; already-migrated files are left untouched
  (idempotent). Run it once over an existing `edge_store/` after setting the key.

## What is deliberately **not** covered

- **Transport**: Labyrinth traffic stays HTTPS-only over its own TLS; ÆTHER mesh sync
  is simulated and not end-to-end encrypted here. Envelopes protect at rest only.
- **Searchable fields / indexes**: everything under encryption is opaque; queries like
  `SceneQuery` run on the decrypted in-memory picture, not on ciphertext.
- **Third-party internals**: v2fly geo datasets, Leaflet/CARTO tiles fetched by the
  COP HTML, and anything inside Labyrinth's server side.
- **Key storage in-process**: protection ends where the process holds the plaintext
  master; OS keystore integration is the deployment's job.
- **Rollback/reorder of whole envelopes**: GCM authenticates each envelope but nothing
  stops swapping two valid envelopes; the record-id-bound info string narrows, but does
  not eliminate, this. Keep a manifest if integrity of sequence matters.
- GCM nonce limits: random nonces are safe for ~2^32 messages per subkey; each
  envelope gets a fresh salt, hence its own subkey.
- Not FIPS validated.
