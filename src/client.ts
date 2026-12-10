import { wrapFetchWithPaymentFromConfig } from "@x402/fetch";
import { ExactEvmScheme } from "@x402/evm";
import { privateKeyToAccount } from "viem/accounts";
import { GuardConfigError, GuardError } from "./errors.js";
import { NETWORK } from "./services.js";

const KEY_RE = /^0x[0-9a-fA-F]{64}$/;
const PASS_RE = /^wp_[A-Za-z0-9_-]{32,64}$/;
export const WARD_PASS_PAY_URL = "https://wardpass.grindfree.net/pay";
const DEFAULT_TIMEOUT_MS = 15_000;

export type PaidFetch = typeof fetch;

export type ClientOptions = {
  /** Caller wallet. Falls back to X402_PRIVATE_KEY, PRIVATE_KEY, or EVM_PRIVATE_KEY. */
  privateKey?: string;
  /**
   * Prepaid Ward Pass token (wp_...). Falls back to WARD_PASS or GRINDFREE_WARD_PASS.
   * No private key needed: buy one from any wallet at https://wardpass.grindfree.net/pay
   * ($1 to $100 in USDC on Base, zero markup). Sent as X-Ward-Pass; debited at list price
   * only on HTTP 200. If a private key is also set, a rejected pass (empty, invalid)
   * falls back to a normal x402 payment from that wallet.
   */
  wardPass?: string;
  /**
   * Injected fetch. Use this in tests (mocked, never pays) or to supply a
   * pre-wrapped x402 fetch. When set, no private key is read or required.
   */
  fetch?: PaidFetch;
  timeoutMs?: number;
};

export function readPrivateKey(explicit?: string): string | undefined {
  return explicit || process.env.X402_PRIVATE_KEY || process.env.PRIVATE_KEY || process.env.EVM_PRIVATE_KEY;
}

export function readWardPass(explicit?: string): string | undefined {
  const t = (explicit || process.env.WARD_PASS || process.env.GRINDFREE_WARD_PASS || "").trim();
  return t || undefined;
}

function x402Fetch(pk: string, baseFetch: typeof fetch): PaidFetch {
  if (!KEY_RE.test(pk)) {
    throw new GuardConfigError("X402_PRIVATE_KEY / PRIVATE_KEY / EVM_PRIVATE_KEY must be 0x + 64 hex characters (caller wallet only).");
  }
  const account = privateKeyToAccount(pk as `0x${string}`);
  return wrapFetchWithPaymentFromConfig(baseFetch, {
    schemes: [{ network: NETWORK, client: new ExactEvmScheme(account) }],
  });
}

/**
 * Wrap a fetch so every request carries X-Ward-Pass. On a 402 (pass empty, invalid or
 * unavailable) it retries once through `fallback` (x402 from the caller's wallet) when given.
 */
export function wardPassFetch(pass: string, baseFetch: typeof fetch = fetch, fallback?: PaidFetch): PaidFetch {
  if (!PASS_RE.test(pass)) {
    throw new GuardConfigError(`WARD_PASS must be a wp_ token (wp_ + 32 to 64 characters). Buy one from any wallet at ${WARD_PASS_PAY_URL}`);
  }
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    headers.set("x-ward-pass", pass);
    const res = await baseFetch(input, { ...init, headers });
    if (res.status === 402 && fallback) return fallback(input, init);
    return res;
  }) as PaidFetch;
}

export function createPaidFetch(opts: ClientOptions = {}): PaidFetch {
  if (opts.fetch) return opts.fetch;
  const pass = readWardPass(opts.wardPass);
  const pk = readPrivateKey(opts.privateKey);
  if (!pass && !pk) {
    throw new GuardConfigError(
      `Missing payment method. Either set WARD_PASS=wp_... (prepaid, no private key: buy $1 to $100 from any wallet at ${WARD_PASS_PAY_URL}) or X402_PRIVATE_KEY (or PRIVATE_KEY / EVM_PRIVATE_KEY) for a Base USDC wallet. GrindFree never supplies keys. For tests, pass { fetch } with a mock.`,
    );
  }
  const viaWallet = pk ? x402Fetch(pk, fetch) : undefined;
  if (!pass) return viaWallet!;
  return wardPassFetch(pass, fetch, viaWallet);
}

export async function postJson(
  paidFetch: PaidFetch,
  url: string,
  body: unknown,
  opts: { timeoutMs?: number; service: string } = { service: "unknown" },
): Promise<Record<string, unknown>> {
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let res: Response;
  try {
    res = await paidFetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(body ?? {}),
      signal: controller.signal,
    });
  } catch (err) {
    const aborted = err instanceof Error && err.name === "AbortError";
    throw new GuardError(aborted ? `Request timed out after ${timeoutMs}ms` : err instanceof Error ? err.message : String(err), {
      service: opts.service,
    });
  } finally {
    clearTimeout(timer);
  }

  const text = await res.text();
  let json: Record<string, unknown>;
  try {
    json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    json = { raw: text.slice(0, 2000) };
  }
  if (!res.ok) {
    let msg = `${opts.service} HTTP ${res.status}`;
    if (res.status === 402) {
      const passErr = res.headers.get("x-ward-pass-error");
      msg += passErr
        ? ` (Ward Pass ${passErr}; top up from any wallet at ${WARD_PASS_PAY_URL}, or set X402_PRIVATE_KEY)`
        : ` (payment required; set WARD_PASS from ${WARD_PASS_PAY_URL} or X402_PRIVATE_KEY)`;
    }
    throw new GuardError(msg, {
      service: opts.service,
      status: res.status,
      body: json,
    });
  }
  return json;
}
