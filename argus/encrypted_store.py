"""inf512-v1 at-rest encryption for ARGUS edge data.

Encrypts the data ARGUS persists locally — edge-store pictures, Firmament
provenance ledgers and the final pipeline picture — with inf512-v1
(512-bit key material). Files use AES-256-GCM envelopes: the payloads are
small JSON documents written one-shot, not block devices, so GCM (which also
authenticates) is the right alg; XTS+HMAC remains available in
``argus.inf512`` for sector-shaped local stores.

Master key: ``INF512_MASTER_KEY`` environment variable, 64 bytes as hex or
base64 — one per device/user/org. Generate once with
``python -c "from argus.inf512 import generate_master_env_value; print(generate_master_env_value())"``
and store it in the platform keystore / secret manager. **Never commit it.**

No master key configured -> files stay plaintext exactly as before, with a
single logged warning per store instance (behaviour-change guard).
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from argus.inf512 import (
    Inf5Error,
    MASTER_KEY_ENV,
    info_string,
    master_from_env,
    migrate_to_gcm,
    open_gcm,
    seal_gcm,
)

LOG = logging.getLogger(__name__)

PRODUCT = "argus-mil"
_PURPOSE_PICTURE = "edge-picture"
_PURPOSE_PROVENANCE = "firmament-provenance"


def _warn_no_key_once(issued: set[str], key: str) -> None:
    if key not in issued:
        issued.add(key)
        LOG.warning(
            "INF512_MASTER_KEY not set; writing %s unencrypted "
            "(set INF512_MASTER_KEY to enable inf512-v1 at-rest encryption)", key,
        )


class EncryptedJsonStore:
    """Writes JSON files as INF5 GCM envelopes bound to the record id.

    Reads transparently handle both plaintext (legacy) and INF5 envelopes;
    rewrite-through-``migrate_to_gcm`` upgrades legacy files in place.
    """

    _no_key_warned: set[str] = set()

    def __init__(self, master: bytes | None = None, env_var: str = MASTER_KEY_ENV):
        if master is None:
            master = master_from_env(env_var)
        self._master = master

    @property
    def enabled(self) -> bool:
        return self._master is not None

    def info(self, purpose: str, record_id: str) -> str:
        # Bind the record id into the subkey derivation.
        return info_string(PRODUCT, purpose, record_id)

    def write(self, path: Path | str, payload: dict, purpose: str, record_id: str) -> bytes:
        blob = json.dumps(payload, indent=2).encode("utf-8")
        if not self.enabled:
            _warn_no_key_once(self._no_key_warned, purpose)
            data = blob
        else:
            data = seal_gcm(self._master, self.info(purpose, record_id), blob)
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_bytes(data)
        temporary.replace(path)
        return data

    def read(self, path: Path | str, purpose: str, record_id: str) -> dict:
        raw = Path(path).read_bytes()
        from argus.inf512 import parse_header

        try:
            parse_header(raw)
        except Inf5Error:
            # Legacy plaintext written before inf512-v1; migrate on write.
            return json.loads(raw.decode("utf-8"))
        if not self.enabled:
            raise Inf5Error(
                f"{path} is inf512-v1 encrypted but no master key is configured"
            )
        blob = open_gcm(self._master, self.info(purpose, record_id), raw)
        return json.loads(blob.decode("utf-8"))

    def migrate_file(self, path: Path | str, purpose: str, record_id: str) -> bool:
        """Re-seal a legacy plaintext file in place. True if rewritten."""
        if not self.enabled:
            return False
        path = Path(path)
        if not path.is_file():
            return False
        before = path.read_bytes()
        sealed = migrate_to_gcm(self._master, self.info(purpose, record_id), before)
        if sealed == before:
            return False  # already an INF5 envelope
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_bytes(sealed)
        temporary.replace(path)
        return True


def read_any(store: EncryptedJsonStore, path: Path | str, purpose: str, record_id: str) -> dict:
    """Convenience reader that tolerates both plaintext and INF5 envelopes."""
    return store.read(path, purpose, record_id)
