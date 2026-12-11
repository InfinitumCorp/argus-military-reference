# >_ARGUS™ Military Edition
# Reference Implementation v0.6

**Military use only.** Human-commanded. Edge-first. Private Firmament provenance.

## What’s new in v0.6

- **Streaming / sequential processing** (`streaming.py`)
- **Common Operating Picture visualization** (`cop.py`) — clean white Infinitum product aesthetic

## Usage

```bash
python main.py
python main.py datasets/sample_observations.csv
```

Open `cop.html` in a browser after running.

## Cyber geo routing

Off by default. Picture output stays the same while the switch is off.
`geoip.dat` and `geosite.dat` are downloaded from pinned v2fly releases into
`data/geo/` and are not committed.

```bash
python3 scripts/fetch_geo_dat.py
python3 main.py --geo-routing on
python3 main.py --show-settings
```

`INFINITUM_GEO_ENABLED=on` or `off` overrides the saved switch for that process.
The saved switch is `argus_settings.json` (`geo_routing`).

All defensive recommendations remain advisory.
Mission data stays on the private Firmament path.

## Labyrinth client artifacts

Optional, explicit CID-authenticated artifact transport: [integration contract](LABYRINTH.md).
No exercise records are exported automatically.

## inf512-v1 encryption at rest

Edge-store pictures, Firmament provenance exports and the final pipeline picture are
sealed with **inf512-v1** (512-bit key material — there is no "AES-512") when
`INF512_MASTER_KEY` is set (64 bytes, hex or base64):

```bash
python -c "from argus.inf512 import generate_master_env_value; print(generate_master_env_value())"
export INF512_MASTER_KEY=<that value>   # store in your keystore, never in git
python main.py
```

Without a key the files stay plaintext exactly as before and one warning is logged.
Existing plaintext files read back transparently and can be migrated in place with
`EncryptedJsonStore.migrate_file`. Scope, limits, and what is *not* covered:
[SECURITY-ENCRYPTION.md](SECURITY-ENCRYPTION.md).
