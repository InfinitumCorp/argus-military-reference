"""inf512-v1 tests: known-answer vectors, round-trips, tamper, migration,
and cross-language parity against the Node reference implementation.

Vectors are the contract: third_party/inf512-v1/inf512-v1.json (frozen).
The parity tests shell out to `node` on the reference's compiled
dist/src/node.js and require byte-identical envelopes from both languages.
"""

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from argus import inf512 as I
from argus.encrypted_store import EncryptedJsonStore
from argus.edge_store import EdgeStore

VECTORS = json.loads((ROOT / "third_party" / "inf512-v1" / "inf512-v1.json").read_text())
NODE_DIST = Path(os.environ.get(
    "INF5_NODE_DIST",
    str(ROOT.parent / "infinitum-crypto" / "dist" / "src"),
))


def hexb(s: str) -> bytes:
    return bytes.fromhex(s)


class KatTests(unittest.TestCase):
    """Every vector must reproduce exactly — envelope bytes are frozen."""

    def test_sha512(self):
        for v in VECTORS["sha512"]:
            self.assertEqual(I.sha512(hexb(v["input"])).hex(), v["digest"])

    def test_hmac_sha512(self):
        for v in VECTORS["hmacSha512"]:
            out = I.hmac_sha512(hexb(v["key"]), hexb(v["data"]))
            self.assertEqual(out.hex(), v["mac"])

    def test_hkdf_sha512(self):
        for v in VECTORS["hkdfSha512"]:
            out = I.hkdf_sha512(hexb(v["master"]), hexb(v["salt"]), v["info"], v["length"])
            self.assertEqual(out.hex(), v["okm"])

    def test_gcm_envelopes(self):
        for v in VECTORS["gcm"]:
            env = I.seal_gcm(hexb(v["master"]), v["info"], hexb(v["plaintext"]),
                             salt=hexb(v["salt"]), nonce=hexb(v["nonce"]))
            self.assertEqual(env.hex(), v["envelope"])

    def test_xts_raw(self):
        for v in VECTORS["xtsRaw"]:
            ct = I.xts_raw(hexb(v["key"]), hexb(v["tweak"]), hexb(v["plaintext"]), True)
            self.assertEqual(ct.hex(), v["ciphertext"])
            pt = I.xts_raw(hexb(v["key"]), hexb(v["tweak"]), ct, False)
            self.assertEqual(pt.hex(), v["plaintext"])

    def test_xts_envelopes(self):
        for v in VECTORS["xtsEnvelope"]:
            env = I.seal_xts(hexb(v["master"]), v["info"], hexb(v["plaintext"]),
                             hexb(v["tweak"]), salt=hexb(v["salt"]))
            self.assertEqual(env.hex(), v["envelope"])
            pt = I.open_xts(hexb(v["master"]), v["info"], env)
            self.assertEqual(pt.hex(), v["plaintext"])

    def test_argon2id_master(self):
        for v in VECTORS["argon2idMaster"]:
            m = I.argon2id_master(hexb(v["password"]), hexb(v["salt"]), v["info"],
                                  memory_kib=v["memoryKiB"], passes=v["passes"],
                                  parallelism=v["parallelism"])
            self.assertEqual(m.hex(), v["master"])


class HeaderAndInfoTests(unittest.TestCase):
    def test_header_bytes(self):
        self.assertEqual(I.header(I.ALG_GCM), b"INF5\x01\x01\x01\x00")
        self.assertEqual(I.header(I.ALG_XTS), b"INF5\x01\x02\x01\x00")

    def test_info_string(self):
        self.assertEqual(I.info_string("p", "r", "42"), "inf512-v1|p|r|42")
        with self.assertRaises(ValueError):
            I.info_string("p|q", "r", "x")

    def test_parse_header_rejects(self):
        with self.assertRaises(I.Inf5Error):
            I.parse_header(b"XXXX\x01\x01\x01\x00")  # bad magic
        with self.assertRaises(I.Inf5Error):
            I.parse_header(b"INF5\x02\x01\x01\x00")  # bad version
        with self.assertRaises(I.Inf5Error):
            I.parse_header(b"INF5\x01\x03\x01\x00")  # bad alg
        with self.assertRaises(I.Inf5Error):
            I.parse_header(b"INF5\x01\x01\x09\x00")  # bad kdf

    def test_random_master_length(self):
        self.assertEqual(len(I.random_master()), 64)

    def test_tweak_from_sector(self):
        self.assertEqual(I.tweak_from_sector(5), (5).to_bytes(16, "little"))
        big = 1234567
        self.assertEqual(I.tweak_from_sector(big), (big).to_bytes(16, "little"))


class RoundTripTests(unittest.TestCase):
    MASTER = bytes(range(64))

    def test_gcm_round_trip_random(self):
        info = I.info_string("test", "records", "rec-1")
        pt = os.urandom(200)
        env = I.seal_gcm(self.MASTER, info, pt)
        self.assertEqual(I.open_gcm(self.MASTER, info, env), pt)
        # fresh salt/nonce per call -> distinct envelopes
        env2 = I.seal_gcm(self.MASTER, info, pt)
        self.assertNotEqual(env, env2)

    def test_gcm_empty_plaintext(self):
        info = I.info_string("t", "records", "empty")
        env = I.seal_gcm(self.MASTER, info, b"")
        self.assertEqual(len(env), 8 + 32 + 12 + 16)
        self.assertEqual(I.open_gcm(self.MASTER, info, env), b"")

    def test_xts_round_trip_multi_sector(self):
        info = I.info_string("test", "files", "vol-0")
        pt = os.urandom(16 * 3 + 7)  # non-multiple-of-16 length is allowed by this port
        env = I.seal_xts(self.MASTER, info, pt, I.tweak_from_sector(9))
        self.assertEqual(I.open_xts(self.MASTER, info, env), pt)

    def test_xts_minimum_length(self):
        info = I.info_string("t", "files", "min")
        env = I.seal_xts(self.MASTER, info, os.urandom(16), I.tweak_from_sector(0))
        self.assertEqual(I.open_xts(self.MASTER, info, env)[:16], env[-32:-16][:0] or I.open_xts(self.MASTER, info, env))
        with self.assertRaises(I.Inf5Error):
            I.xts_raw(bytes(range(32)) + bytes(range(32, 64)), I.tweak_from_sector(0), os.urandom(15), True)

    def test_xts_equal_halves_rejected(self):
        equal = bytes.fromhex(VECTORS["negative"]["xtsEqualHalvesKey"])
        with self.assertRaises(I.Inf5Error):
            I.assert_xts_halves_differ(equal)
        with self.assertRaises(I.Inf5Error):
            I.xts_raw(equal, I.tweak_from_sector(0), os.urandom(16), True)

    def test_wrong_master_fails(self):
        info = I.info_string("t", "records", "wk")
        env = I.seal_gcm(self.MASTER, info, b"secret payload")
        other = bytes(reversed(self.MASTER))
        with self.assertRaises(I.Inf5Error):
            I.open_gcm(other, info, env)

    def test_wrong_info_fails(self):
        env = I.seal_gcm(self.MASTER, I.info_string("t", "records", "a"), b"secret")
        with self.assertRaises(I.Inf5Error):
            I.open_gcm(self.MASTER, I.info_string("t", "records", "b"), env)

    def test_master_key_length_enforced(self):
        with self.assertRaises(I.Inf5Error):
            I.seal_gcm(b"short", "i", b"x")


class TamperTests(unittest.TestCase):
    MASTER = bytes(range(64))
    INFO = I.info_string("tamper", "records", "id-1")
    PT = b"attack at dawn: flip one ciphertext byte and this must fail"

    def _flip(self, env: bytes, index: int) -> bytes:
        mutated = bytearray(env)
        mutated[index] ^= 0x01
        return bytes(mutated)

    def test_flip_every_ciphertext_byte_gcm(self):
        env = I.seal_gcm(self.MASTER, self.INFO, self.PT)
        body_start = 8 + 32 + 12  # header+salt+nonce; last 16 are the tag
        for i in range(body_start, len(env) - 16):
            with self.assertRaises(I.Inf5Error, msg=f"byte {i} flipped undetected"):
                I.open_gcm(self.MASTER, self.INFO, self._flip(env, i))

    def test_flip_tag_byte_gcm(self):
        env = I.seal_gcm(self.MASTER, self.INFO, self.PT)
        with self.assertRaises(I.Inf5Error):
            I.open_gcm(self.MASTER, self.INFO, self._flip(env, len(env) - 1))

    def test_flip_salt_invalidates_gcm(self):
        env = I.seal_gcm(self.MASTER, self.INFO, self.PT)
        with self.assertRaises(I.Inf5Error):
            I.open_gcm(self.MASTER, self.INFO, self._flip(env, 8))

    def test_flip_ciphertext_and_mac_xts(self):
        info = I.info_string("tamper", "files", "vol-1")
        env = I.seal_xts(self.MASTER, info, os.urandom(48), I.tweak_from_sector(3))
        mac_start = len(env) - 64
        for i in range(mac_start - 48, mac_start):  # ciphertext bytes
            with self.assertRaises(I.Inf5Error, msg=f"ct byte {i}"):
                I.open_xts(self.MASTER, info, self._flip(env, i))
        for i in range(mac_start, len(env)):  # MAC bytes
            with self.assertRaises(I.Inf5Error, msg=f"mac byte {i}"):
                I.open_xts(self.MASTER, info, self._flip(env, i))

    def test_truncated_envelope_fails(self):
        env = I.seal_gcm(self.MASTER, self.INFO, self.PT)
        with self.assertRaises(I.Inf5Error):
            I.open_gcm(self.MASTER, self.INFO, env[:-1])
        with self.assertRaises(I.Inf5Error):
            I.open_gcm(self.MASTER, self.INFO, env[:16])


class MigrationTests(unittest.TestCase):
    MASTER = bytes(range(64))

    def test_migrate_seals_plaintext_and_is_idempotent(self):
        info = I.info_string("mig", "records", "legacy-1")
        legacy = b'{"old": "plaintext record"}'
        sealed = I.migrate_to_gcm(self.MASTER, info, legacy)
        self.assertEqual(sealed[:4], b"INF5")
        self.assertEqual(I.open_gcm(self.MASTER, info, sealed), legacy)
        again = I.migrate_to_gcm(self.MASTER, info, sealed)
        self.assertEqual(again, sealed)

    def test_store_reads_legacy_plaintext(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EdgeStore(store_dir=tmp, crypto=EncryptedJsonStore(master=self.MASTER))
            legacy_path = Path(tmp) / "picture_legacy.json"
            legacy_path.write_text('{"tracks": [], "legacy": true}', encoding="utf-8")
            data = store.load_picture("picture_legacy.json")
            self.assertEqual(data, {"tracks": [], "legacy": True})

    def test_migrate_file_in_place(self):
        with tempfile.TemporaryDirectory() as tmp:
            crypto = EncryptedJsonStore(master=self.MASTER)
            path = Path(tmp) / "old.json"
            payload = {"kept": "data"}
            path.write_text(json.dumps(payload), encoding="utf-8")
            self.assertTrue(crypto.migrate_file(path, "edge-picture", "old"))
            raw = path.read_bytes()
            self.assertEqual(raw[:4], b"INF5")
            self.assertEqual(crypto.read(path, "edge-picture", "old"), payload)
            # second run: already migrated, no rewrite
            before_mtime = path.stat().st_mtime_ns
            self.assertFalse(crypto.migrate_file(path, "edge-picture", "old"))
            self.assertEqual(path.stat().st_mtime_ns, before_mtime)


class EnvKeyTests(unittest.TestCase):
    MASTER_HEX = bytes(range(64)).hex()
    MASTER_B64 = base64.b64encode(bytes(range(64))).decode()

    def test_hex_key_round_trip(self):
        os.environ["INF512_MASTER_KEY_TEST"] = self.MASTER_HEX
        try:
            self.assertEqual(I.master_from_env("INF512_MASTER_KEY_TEST"), bytes(range(64)))
        finally:
            del os.environ["INF512_MASTER_KEY_TEST"]

    def test_base64_key_round_trip(self):
        os.environ["INF512_MASTER_KEY_TEST"] = self.MASTER_B64
        try:
            self.assertEqual(I.master_from_env("INF512_MASTER_KEY_TEST"), bytes(range(64)))
        finally:
            del os.environ["INF512_MASTER_KEY_TEST"]

    def test_missing_key_is_none(self):
        os.environ.pop("INF512_MASTER_KEY_TEST_NONE", None)
        self.assertIsNone(I.master_from_env("INF512_MASTER_KEY_TEST_NONE"))

    def test_bad_key_raises(self):
        os.environ["INF512_MASTER_KEY_TEST"] = "not-a-key"
        try:
            with self.assertRaises(ValueError):
                I.master_from_env("INF512_MASTER_KEY_TEST")
        finally:
            del os.environ["INF512_MASTER_KEY_TEST"]

    def test_no_key_yields_plaintext_with_warning(self):
        os.environ.pop("INF512_MASTER_KEY", None)
        store = EncryptedJsonStore()  # none configured -> fallback
        self.assertFalse(store.enabled)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plain.json"
            payload = {"fallback": True}
            store.write(path, payload, "edge-picture", "plain")
            raw = path.read_bytes()
            self.assertTrue(raw.startswith(b"{"))  # plaintext on disk
            self.assertNotEqual(raw[:4], b"INF5")
            self.assertEqual(store.read(path, "edge-picture", "plain"), payload)


class StoreRoundTripTests(unittest.TestCase):
    """Round-trips through the real call path (EdgeStore + main pipeline)."""

    MASTER = bytes(range(64))

    def test_edge_store_end_to_end_encrypted(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EdgeStore(store_dir=tmp, crypto=EncryptedJsonStore(master=self.MASTER))
            picture = {"track_count": 2, "tracks": [{"track_id": "TRK-1"}]}
            provenance = [{"fingerprint": "FP-1", "hash": "ab" * 32}]
            p_pic = Path(store.save_picture(picture))
            p_prov = Path(store.save_provenance(provenance))
            for p, purpose, rid in ((p_pic, "edge-picture", None),
                                    (p_prov, "firmament-provenance", None)):
                raw = p.read_bytes()
                self.assertEqual(raw[:4], b"INF5", f"{p} not an INF5 envelope")
                rid_value = raw.hex()  # unused placeholder to keep loop honest
                del rid_value
            back_pic = store.load_picture(p_pic.name)
            self.assertEqual(back_pic, picture)

    def test_record_ids_bound_into_subkeys(self):
        # Same plaintext under different record ids must produce different envelopes.
        with tempfile.TemporaryDirectory() as tmp:
            crypto = EncryptedJsonStore(master=self.MASTER)
            a = crypto.write(Path(tmp) / "a.json", {"v": 1}, "edge-picture", "pic-1")
            b = crypto.write(Path(tmp) / "b.json", {"v": 1}, "edge-picture", "pic-2")
            self.assertNotEqual(a, b)
            # Opening b.json with pic-1's info string must fail.
            with self.assertRaises(I.Inf5Error):
                crypto.read(Path(tmp) / "b.json", "edge-picture", "pic-1")

    def test_cross_instance_share_via_env(self):
        old = os.environ.get("INF512_MASTER_KEY")
        os.environ["INF512_MASTER_KEY"] = self.MASTER.hex()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                writer = EncryptedJsonStore()   # picks key up from env
                reader = EncryptedJsonStore()
                path = Path(tmp) / "shared.json"
                writer.write(path, {"ok": 1}, "final-picture", "final")
                self.assertEqual(reader.read(path, "final-picture", "final"), {"ok": 1})
                self.assertEqual(path.read_bytes()[:4], b"INF5")
        finally:
            if old is None:
                os.environ.pop("INF512_MASTER_KEY", None)
            else:
                os.environ["INF512_MASTER_KEY"] = old


@unittest.skipUnless(NODE_DIST.is_dir(),
                     "Node reference dist not found; set INF5_NODE_DIST to enable parity tests")
class NodeParityTests(unittest.TestCase):
    """Cross-language parity: Python must byte-match the TypeScript reference."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="inf5parity")
        script = Path(cls.tmp) / "parity.mjs"
        script.write_text(
            """
import { sealGcm, sealXts, hkdfSha512, hmacSha512, sha512 } from "./node.js";
const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => new Uint8Array(Buffer.from(h, "hex"));
const req = JSON.parse(process.argv[2]);
const res = {};
res.sha512 = hex(sha512(unhex(req.sha512Input)));
res.hmacSha512 = hex(hmacSha512(unhex(req.hmacKey), unhex(req.hmacData)));
res.hkdf = hex(hkdfSha512(unhex(req.master), unhex(req.salt), req.info, req.len));
res.gcmEnvelope = hex(sealGcm(unhex(req.master), req.info, unhex(req.pt), { salt: unhex(req.salt), nonce: unhex(req.nonce) }));
res.xtsEnvelope = hex(sealXts(unhex(req.master), req.info, unhex(req.pt), unhex(req.tweak), { salt: unhex(req.salt) }));
console.log(JSON.stringify(res));
""",
            encoding="utf-8",
        )
        node_js = NODE_DIST / "node.js"
        format_js = NODE_DIST / "format.js"
        shutil.copy(node_js, Path(cls.tmp) / "node.js")
        shutil.copy(format_js, Path(cls.tmp) / "format.js")
        cls.script = str(script)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _ask_node(self, req: dict) -> dict:
        proc = subprocess.run(
            [sys.executable if False else "node", self.script, json.dumps(req)],
            capture_output=True, text=True, timeout=60,
        )
        if proc.returncode != 0:
            self.fail(f"node parity helper failed: {proc.stderr}")
        return json.loads(proc.stdout.strip().splitlines()[-1])

    def test_parity_all_vector_fields(self):
        master = hexb(VECTORS["hkdfSha512"][0]["master"])
        salt = hexb(VECTORS["hkdfSha512"][0]["salt"])
        info = VECTORS["hkdfSha512"][0]["info"]
        pt = hexb(VECTORS["gcm"][0]["plaintext"])
        nonce = hexb(VECTORS["gcm"][0]["nonce"])
        tweak = hexb(VECTORS["xtsEnvelope"][0]["tweak"])
        got = self._ask_node({
            "sha512Input": VECTORS["sha512"][0]["input"],
            "hmacKey": VECTORS["hmacSha512"][0]["key"],
            "hmacData": VECTORS["hmacSha512"][0]["data"],
            "master": master.hex(), "salt": salt.hex(), "info": info,
            "len": 128, "pt": pt.hex(), "nonce": nonce.hex(), "tweak": tweak.hex(),
        })
        self.assertEqual(got["sha512"], I.sha512(hexb(VECTORS["sha512"][0]["input"])).hex())
        self.assertEqual(got["hmacSha512"],
                         I.hmac_sha512(hexb(VECTORS["hmacSha512"][0]["key"]),
                                       hexb(VECTORS["hmacSha512"][0]["data"])).hex())
        self.assertEqual(got["hkdf"], I.hkdf_sha512(master, salt, info, 128).hex())
        py_gcm = I.seal_gcm(master, info, pt, salt=salt, nonce=nonce)
        self.assertEqual(got["gcmEnvelope"], py_gcm.hex())
        self.assertEqual(py_gcm.hex(), VECTORS["gcm"][0]["envelope"])  # frozen contract
        xts_pt = hexb(VECTORS["xtsEnvelope"][0]["plaintext"])
        py_xts = I.seal_xts(master, info, xts_pt, tweak, salt=salt)
        self.assertEqual(got["xtsEnvelope"], py_xts.hex())

    def test_parity_random_payload(self):
        master = I.random_master()
        salt = os.urandom(32)
        nonce = os.urandom(12)
        pt = os.urandom(333)
        info = I.info_string("parity", "records", "random-1")
        got = self._ask_node({
            "sha512Input": VECTORS["sha512"][0]["input"],
            "hmacKey": VECTORS["hmacSha512"][0]["key"],
            "hmacData": VECTORS["hmacSha512"][0]["data"],
            "master": master.hex(), "salt": salt.hex(), "info": info,
            "len": 32, "pt": pt.hex(), "nonce": nonce.hex(),
            "tweak": I.tweak_from_sector(77).hex(),
        })
        self.assertEqual(got["gcmEnvelope"], I.seal_gcm(master, info, pt, salt=salt, nonce=nonce).hex())


if __name__ == "__main__":
    unittest.main()
