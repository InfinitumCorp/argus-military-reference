# inf512-v1 upstream

Vendored from `InfinitumCorp/infinitum-crypto`, branch `feat/inf512-v1`.

- Upstream commit: `6d7b7751354059ee594cf3635e9cdf07780da371` ("Add README and SECURITY-ENCRYPTION.md")
- Files copied unmodified (byte-identical) into `third_party/inf512-v1/`:
  - `vectors/inf512-v1.json` (frozen known-answer vectors)
  - `README.md`
  - `SECURITY-ENCRYPTION.md`
- `src/*.ts` is the Node/WebCrypto TypeScript reference; this repo consumes the vectors directly via
  the Python port in `argus/inf512.py`. No library code was altered — only the vectors, docs and this
  note were vendored.
