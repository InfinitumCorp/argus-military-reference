# Edge-local store with delayed mesh sync.
#
# Files are sealed with inf512-v1 (512-bit key material, AES-256-GCM) when an
# INF512_MASTER_KEY is configured; without one they stay plaintext as before
# and a single warning is logged. See argus/encrypted_store.py and
# SECURITY-ENCRYPTION.md.
import json
from datetime import datetime, timezone
from typing import List, Dict, Any

from argus.encrypted_store import EncryptedJsonStore

_PICTURE = "edge-picture"
_PROVENANCE = "firmament-provenance"


class EdgeStore:
    def __init__(self, store_dir: str = "edge_store", crypto: EncryptedJsonStore | None = None):
        self.store_dir = str(store_dir)
        self.crypto = crypto or EncryptedJsonStore()
        self.pending_sync: List[Dict[str, Any]] = []

    def save_picture(self, picture: Dict[str, Any]) -> str:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = f"{self.store_dir}/picture_{ts}.json"
        self.crypto.write(path, picture, _PICTURE, f"picture-{ts}")
        self.pending_sync.append({"type": "picture", "path": path, "timestamp": ts})
        return path

    def save_provenance(self, records: List[Dict[str, Any]]) -> str:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = f"{self.store_dir}/provenance_{ts}.json"
        payload = {"recorded_at": datetime.now(timezone.utc).isoformat(), "ledger": "private_firmament", "records": records}
        self.crypto.write(path, payload, _PROVENANCE, f"provenance-{ts}")
        self.pending_sync.append({"type": "provenance", "path": path, "timestamp": ts})
        return path

    def load_picture(self, name: str) -> Dict[str, Any]:
        """Read a stored picture back (plaintext legacy or INF5 envelope)."""
        record_id = name.replace("picture_", "").removesuffix(".json") if name.startswith("picture_") else name
        return self.crypto.read(f"{self.store_dir}/{name}", _PICTURE, f"picture-{record_id}")

    def pending_count(self) -> int:
        return len(self.pending_sync)

    def simulate_mesh_sync(self) -> Dict[str, Any]:
        synced = len(self.pending_sync)
        self.pending_sync.clear()
        return {"status": "synced", "items_synced": synced, "via": "ÆTHER mesh", "timestamp": datetime.now(timezone.utc).isoformat()}
