/**
 * NETSEC hardening module (RFC-006, branch `netsec-hardening`).
 *
 * Three controls, all enforced here so the hardening lives in one auditable place:
 *   P1 — Macro allowlist (PRIMARY control, fail-closed). Only exact macro UIDs on
 *        KM_MACRO_ALLOWLIST may be triggered. Empty/unset ⇒ reject ALL.
 *   P2 — Loopback-only egress + scoped TLS. No process-wide TLS disable; certificate
 *        validation is bypassed ONLY for loopback (self-signed KM cert). Any non-loopback
 *        host is refused at the transport layer (and at config load).
 *   P3 — Audit log. One line per trigger attempt (allow AND deny) to a NETSEC-owned log.
 *
 * No new runtime dependency: uses node:https / node:http (undici's `dispatcher` is not
 * importable as a bare specifier in this Node build; node:https.Agent always is).
 */

import https from "node:https";
import http from "node:http";
import { appendFile, mkdir } from "node:fs/promises";
import { homedir } from "node:os";
import { join, dirname } from "node:path";

// ---------------------------------------------------------------------------
// P2 — loopback enforcement + scoped TLS
// ---------------------------------------------------------------------------

/** Hosts considered same-Mac loopback. Anything else is refused in Phase 1. */
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

export function isLoopbackHost(host: string): boolean {
  return LOOPBACK_HOSTS.has(String(host).trim().toLowerCase());
}

/** Throw if `host` is not loopback. Used at config load and per request. */
export function assertLoopbackHost(host: string): void {
  if (!isLoopbackHost(host)) {
    throw new Error(
      `NETSEC P2: refusing non-loopback host "${host}". Phase 1 is same-Mac, loopback-only ` +
        `(allowed: 127.0.0.1, localhost, ::1).`
    );
  }
}

// Insecure agent used ONLY for the loopback self-signed KM cert. Scoped — never global.
const loopbackHttpsAgent = new https.Agent({ rejectUnauthorized: false, keepAlive: false });

export interface HttpResult {
  status: number;
  ok: boolean;
  headers: Record<string, string>;
  body: string;
}

/**
 * Minimal GET that replaces global `fetch` for KM egress. Loopback-only:
 * refuses any non-loopback host (defense-in-depth for every caller, incl.
 * test_machine_connection). HTTPS to loopback uses the scoped insecure agent;
 * HTTP needs no agent. Resolves for any HTTP status (incl. 4xx/5xx, like fetch);
 * rejects only on a transport-level error.
 */
export function httpGet(urlStr: string, headers: Record<string, string> = {}): Promise<HttpResult> {
  return new Promise((resolve, reject) => {
    let url: URL;
    try {
      url = new URL(urlStr);
    } catch (e) {
      reject(new Error(`NETSEC: invalid URL "${urlStr}"`));
      return;
    }

    // Refuse non-loopback egress at the transport layer.
    try {
      assertLoopbackHost(url.hostname);
    } catch (e) {
      reject(e as Error);
      return;
    }

    const isHttps = url.protocol === "https:";
    const lib = isHttps ? https : http;
    const options: https.RequestOptions = {
      method: "GET",
      headers,
      // self-signed KM cert is acceptable on loopback only
      ...(isHttps ? { agent: loopbackHttpsAgent } : {}),
    };

    const req = lib.request(url, options, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c) => chunks.push(c as Buffer));
      res.on("end", () => {
        const status = res.statusCode ?? 0;
        const outHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          outHeaders[k] = Array.isArray(v) ? v.join(", ") : String(v ?? "");
        }
        resolve({
          status,
          ok: status >= 200 && status < 300,
          headers: outHeaders,
          body: Buffer.concat(chunks).toString("utf-8"),
        });
      });
    });
    req.on("error", (err) => reject(err));
    req.end();
  });
}

// ---------------------------------------------------------------------------
// P1 — macro allowlist (fail-closed, UID exact-match)
// ---------------------------------------------------------------------------

/** Parse KM_MACRO_ALLOWLIST (comma-separated macro UIDs) into a Set. */
export function getAllowlist(): Set<string> {
  const raw = process.env.KM_MACRO_ALLOWLIST ?? "";
  return new Set(
    raw
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0)
  );
}

/**
 * True only if `macro` is an exact UID on the allowlist. Empty/unset allowlist ⇒
 * false (fail-closed). Because the allowlist holds UIDs, a name-based `macro` arg
 * will not match — enforcing Phase-1 UID-only triggering.
 */
export function isMacroAllowed(macro: string): boolean {
  return getAllowlist().has(String(macro).trim());
}

// ---------------------------------------------------------------------------
// P3 — audit log (allow AND deny)
// ---------------------------------------------------------------------------

export function auditLogPath(): string {
  return process.env.KM_AUDIT_LOG || join(homedir(), "Library", "Logs", "km-arm-audit.log");
}

/** Strip control chars / collapse whitespace so each attempt stays one line. */
function sanitizeField(v: string | undefined): string {
  if (v === undefined || v === null) return "";
  return String(v).replace(/[\r\n\t]+/g, " ").replace(/[\x00-\x1f\x7f]/g, "").trim();
}

export interface AuditEntry {
  tool: string;
  macro: string;
  value?: string;
  decision: "allow" | "deny";
  success: boolean;
}

/**
 * Append one audit line:
 *   <ISO-8601> · <tool> · <macro UID> · <value> · <allow|deny> · <success>
 * Never logs the credential (only tool/macro/value/decision/success). Best-effort:
 * an audit write failure must not crash a trigger, but is surfaced to stderr.
 */
export async function auditTrigger(entry: AuditEntry): Promise<void> {
  const ts = new Date().toISOString();
  const line =
    [
      ts,
      sanitizeField(entry.tool),
      sanitizeField(entry.macro),
      sanitizeField(entry.value),
      entry.decision,
      String(entry.success),
    ].join(" · ") + "\n";

  const path = auditLogPath();
  try {
    await mkdir(dirname(path), { recursive: true });
    // mode applies only on create — keep the NETSEC-owned log private.
    await appendFile(path, line, { mode: 0o600 });
  } catch (err) {
    console.error(
      `NETSEC P3: failed to write audit log at ${path}: ${err instanceof Error ? err.message : err}`
    );
  }
}
