# ACA UI Reconstruction Control Plane (SMP v1.0.0 — Security-Hardened Local Release)

Local-first, zero-new-dependency control plane implementing Batch 1 (`TASK-00`–`TASK-04`) plus the Owner-authorized security remediation (`R0`–`R5`, `ACA-UIR-STATE-B-SECURITY-REMEDIATION-AND-PRODUCTION-001`).

## Scope & Governance Posture

- **Offline / Zero-AI core:** No runtime imports or calls to `@google/genai`, no `GEMINI_API_KEY` usage, and no cloud inference or external CDN fonts.
- **Zero new dependencies:** Uses Node.js 22 built-ins (`node:crypto`, `node:fs`, `node:net`, `node:path`, `node:async_hooks`, `node:test`) and existing packages without modifying `package.json` or `bun.lock` (`ADR-06`).
- **Local persistence only:** All project records, immutable `0444` source originals, read-only `0444` versioned specs, hash-chained JSONL ledgers, and `.tar.gz` exports live under `smp-workspace/`.
- **Release scope:** Controlled **local loopback production release only**. Public internet, LAN, wildcard binds (`0.0.0.0`), and unverified proxies are strictly disabled (`OQ-01`, `OQ-07`).

## Running Locally (Production & Development)

```bash
# Build static SPA assets into dist/
npm run build

# Start hardened local loopback production server (http://127.0.0.1:3000)
NODE_ENV=production NETWORK_MODE=loopback BIND_HOST=127.0.0.1 npm start

# Development mode (loopback only; HMR disabled)
NETWORK_MODE=loopback BIND_HOST=127.0.0.1 npm run dev

# Verification suites (run with NODE_ENV=test)
NODE_ENV=test npm run test:batch1
NODE_ENV=test npx tsx --test tests/security-remediation.test.ts
```

> **Important (`OQ-01` / `OQ-02`):** Starting with `--host 0.0.0.0`, `BIND_HOST=0.0.0.0`, `NETWORK_MODE=platform_proxy`, or `NETWORK_MODE=public_tls_required` is intentionally refused at startup (`exit 1`). `Content-Security-Policy` sets `frame-ancestors 'none'`, blocking third-party iframe embedding until a specific origin is verified and approved by the Owner.

## Security & Trust Model (`ADR-01` – `ADR-06`, `OQ-01` – `OQ-07`)

- **Network & HTTP (`ADR-02`):** Loopback-only (`127.0.0.1` / `::1`). Strict `Host` allowlist (`403 INVALID_HOST`), exact `Origin` host+port match with no sibling auto-trust (`403 INVALID_ORIGIN`), `Sec-Fetch-Site: cross-site` blocked (`403`), `Content-Type: application/json` required on JSON auth endpoints (`415`), `30s` upload timeout, and strict CSP/security headers (`nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy`, `X-Frame-Options: DENY`, `CSP frame-ancestors 'none'`).
- **Owner Bootstrap & Corrupt-Store Lock (`ADR-01`, `OQ-04`, `OQ-06`):**
  - First-run claim requires loopback peer **and** a one-time CSPRNG 256-bit token from `smp-workspace/_auth/bootstrap.token` (`0600` inside `0700` `_auth/`). Only the file path is printed to stdout; raw tokens are never logged.
  - Restarting before first claim invalidates the previous token and rotates a fresh one (`OQ-04`).
  - Corrupt, unreadable, symlinked, or world/group-readable `owner.json` resolves to `'corrupt'` and returns **`503 CREDENTIAL_STORE_CORRUPT`** on setup, login, and password change — **never auto-reopens setup** and **cannot be bypassed by `OWNER_PASSWORD`**.
  - Existing valid `owner.json` stays authoritative even when `OWNER_PASSWORD` is set (`OQ-06`).
- **Password Policy & `scrypt` (`SEC-B-11`, `SEC-B-12`):** Unified policy (`10..256` chars, rejects leading/trailing whitespace and whitespace-only strings). Single committed `scrypt` profile `{N: 16384, r: 8, p: 1, keylen: 64, maxmem: 67108864}` stored in `owner.json` (`schemaVersion: '1.1.0'`, backward-compatible read for `'1.0.0'`), guarded by `<= 2` concurrent derivations.
- **Sessions & Rate Limiting (`SEC-B-05`, `SEC-B-13`, `OQ-05`):** In-memory SHA-256-hashed 256-bit Bearer tokens (`8h` absolute TTL, `30m` idle timeout, `10` max active sessions). Bounded failure tracker (`<= 1024` client keys), separate setup (`5/60s`) and login (`8/60s`) throttles with exponential backoff, right-to-left trusted-proxy IP parsing (disabled by default: `TRUST_PROXY=false`), and soft global delay instead of hard global `429`.
- **Auth Audit & Recovery (`ADR-04`, `OQ-05`, `OQ-06`):**
  - Hash-chained `smp-workspace/_auth/auth-audit.jsonl` (`0600`). State-changing auth operations (`setup`, `login`, `change-password`, offline CLI reset) fail closed (`503 AUDIT_WRITE_FAILED`) if audit write fails; `logout` always revokes memory session immediately.
  - `POST /api/auth/change-password` backs up prior `owner.json` (`0600`), records `PASSWORD_CHANGED`, rotates credentials, and revokes **all** sessions including current (`OQ-05`).
  - Offline host-authenticated recovery CLI:
    ```bash
    npx tsx scripts/reset-owner.ts --confirm-owner-reset
    ```
    Prompts via hidden stdin (never CLI flags), preserves existing/corrupt `owner.json` verbatim (`0600`) with SHA-256, appends `OWNER_PASSWORD_RESET_CLI` before atomic replacement, and sets `minSessionCreatedAt` to invalidate pre-reset sessions.
- **Concurrency & Ledger Integrity (`ADR-05`, `SEC-B-09`, `SEC-B-10`, `SEC-B-15`):**
  - Centralized lock hierarchy (`projectLock` → `registryLock`) with `10s` acquisition timeout across all mutators.
  - All 4 project ledgers (`sources/index.jsonl`, `gates/approvals.jsonl`, `gates/stops.jsonl`, `logs/operations.jsonl` incl. `exec.ts` entries) are SHA-256 hash-chained. Existing unchained `operations.jsonl` migrates reversibly by preserving raw bytes at `logs/operations.legacy.<ISO>.jsonl` (`0444`) and anchoring `legacySha256` at `seq: 1`.
  - Atomic temp files use a random 6-byte hex nonce + exclusive `'wx'` create.
- **Private Resource Protection (`SEC-B-17`):** Pre-static deny middleware blocks `/assets/aistudio`, `/smp-workspace`, `/server`, `/scripts`, `/tests`, `/.env`, `/.git`, `/.aistudio`, and config files (`404`). Production (`NODE_ENV=production`) serves `dist/` only with zero Vite dev port (`:24678`).

## Four-Tier Ledger Assurance Boundary (`ADR-05`)

1. **SHA-256 checksum:** Detects accidental file drift against a digest snapshot.
2. **Hash-chain integrity:** Detects interior edits, deletions, insertions, or reordering from `GENESIS` to tip.
3. **HMAC authentication:** *Not enabled in this release (`AUDIT_HMAC_KEY` excluded per `OQ-06`).*
4. **Independent external proof:** Only an Owner-held digest stored *outside* the host detects full local rewrite, tail truncation, or disk rollback. Checksums bundled inside the same `.tar.gz` archive are **not** independent control proof.

## Backup, Export, and Rollback

- **Project backups:** `POST /api/projects/:id/export` builds deterministic `.tar.gz` + `.SHA256SUMS.txt` (includes `logs/operations.legacy.*.jsonl` backups; excludes `smp-workspace/_auth/`). Store copies externally because container disks are ephemeral.
- **Code rollback:** Restore from the sealed immutable ZIP baseline (`State B` `ca76d0b3…` or `State A` `addb6d6c…` — note State A re-opens unauthenticated `0.0.0.0` exposure!). Never delete `smp-workspace/projects/**` or corrupt `owner.json` without first archiving a `0600` forensic copy.

## Known Limitations

- **Single-Owner MVP (`ADR-03` / `OQ-03`):** No cryptographic separation exists between human Owner and agent session during single-Owner operation. Provenance metadata (`authenticatedActor`, `authSource`, `requestedLabel`, `decisionOrigin`) records context, not multi-user RBAC.
- **AI Studio proxy (`OQ-07`):** Remains `UNKNOWN`. Do not expose publicly or assume upstream TLS/auth/IP forwarding.
- **No MFA / SSO:** Password-only local auth is unsuitable for direct public internet exposure.
- **Single-process locks:** In-memory mutexes do not coordinate multiple Node worker processes.
- **Platform `public/assets/aistudio/`:** Live tree contains a platform paste attachment blocked at runtime by pre-static deny middleware (`404`).
- **Windows execution:** Cross-platform filename/path rules are unit-tested on Linux; actual Windows NTFS execution is `NOT VERIFIED`.
