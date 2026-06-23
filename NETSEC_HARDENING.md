# NETSEC hardening fork — `netsec-hardening`

Joe-owned private hardened fork of [`akari2600/keyboard-maestro-mcp`](https://github.com/akari2600/keyboard-maestro-mcp),
pinned at tag `0.1.1` (commit `49902673698acbf37bdf02ef8b036b90e40d1227`). Governed by **RFC-006**
(Home Network Security). Phase 1 = **read-only capture, same-Mac loopback-only**.

All hardening lives in **`src/security.ts`** and is wired into `src/index.ts`. Three controls:

## P1 — Macro allowlist (PRIMARY control, fail-closed)
- Env var **`KM_MACRO_ALLOWLIST`** = comma-separated **macro UIDs** (exact match).
- Enforced inside `triggerMacro()` — the single chokepoint every trigger path routes through
  (`trigger_macro`, `trigger_macro_on_all`, `get_clipboard_result`, `trigger_and_capture`).
- **Empty / unset ⇒ reject ALL** (fail-closed). Phase 1 is **UID-only** — a macro *name* will not
  match a UID allowlist and is rejected.
- The **Save-Clipboard macro UID** (`get_clipboard_result` / `trigger_and_capture` use it internally)
  must itself be on the allowlist.

## P2 — Loopback-only egress + scoped TLS
- The upstream process-wide `NODE_TLS_REJECT_UNAUTHORIZED="0"` is **removed**.
- Certificate validation is bypassed **only** for the loopback self-signed KM cert, via a scoped
  `https.Agent({ rejectUnauthorized: false })` in `src/security.ts`.
- **Non-loopback hosts are refused** both at config load (`getMachines()`) and at the transport
  layer (`httpGet()` — so `test_machine_connection` is covered too). Allowed: `127.0.0.1`,
  `localhost`, `::1`.

## P3 — Audit log (allow AND deny)
- One line per trigger attempt to **`~/Library/Logs/km-arm-audit.log`** (override **`KM_AUDIT_LOG`**),
  created mode `600`.
- Format: `<ISO-8601> · <tool> · <macro UID> · <value> · <allow|deny> · <success>`.
- Logs both allowlist-denied and allowed attempts. **Never logs the credential.**

## Known residuals (not closed by this fork — RFC-006 §3a, §4 F3)
- **Local-credential abuse:** a separate local process holding the KM Web-Server credential talks to
  KM directly, bypassing this allowlist. Levers: Keychain custody, minimal active library, optional
  dedicated KM profile. Loopback confines it to same-Mac.
- **F3 `%TriggerValue%` filename injection:** the generated Save-Clipboard macro interpolates
  `%TriggerValue%` into a WriteFile *filename* (never a shell/AppleScript action). The MCP's own
  callers use random hex (safe). Allowlisted macros must sanitize `%TriggerValue%` wherever it
  reaches a path — a KM-macro-authoring rule (RFC-006 §6), not a code patch.

## Build
```
npm ci --ignore-scripts
npm run build
```
Never `npx`-latest; always `npm ci` against the committed lockfile.
