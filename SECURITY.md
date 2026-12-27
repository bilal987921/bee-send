# Security Policy — Bee Send

## Security Architecture
- **End-to-End Encryption:** All file chunks are encrypted client-side with `AES-256-GCM` using a key derived from the transfer code via `PBKDF2-HMAC-SHA256` (100,000 iterations) and a fresh per-transfer salt.
- **Zero-Knowledge Relay:** `bee_relay.py` only receives `SHA-256(secret_code)` as a room identifier and relays ciphertext strictly in memory (zero disk writes).
- **Stream Authentication:** Each parallel LAN data stream requires a random per-session token verified in constant time (`hmac.compare_digest`).
- **Safety Limits:** Bounded control JSON size (`2 MB`), bounded ciphertext frame lengths, strict `safe_rel_path()` traversal checks, and symlink skipping.
- **Integrity Verification:** Official GitHub Releases include `SHA256SUMS.txt`.

## Verifying Downloads (PowerShell)
```powershell
Get-FileHash ".\Bee Send.exe" -Algorithm SHA256
```

## Reporting a Vulnerability
Please open a GitHub Security Advisory on `bilal987921/bee-send`.
