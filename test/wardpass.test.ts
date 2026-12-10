import { test } from "node:test";
import assert from "node:assert/strict";
import { createPaidFetch, wardPassFetch, postJson, readWardPass, GuardConfigError, GuardError, createGuard } from "../src/index.js";

const PASS = "wp_" + "a".repeat(32);

function recorder(status: number, extraHeaders: Record<string, string> = {}, body: unknown = { ok: true }) {
  const seen: Array<{ url: string; headers: Headers }> = [];
  const f = (async (input: any, init?: RequestInit) => {
    seen.push({ url: String(input), headers: new Headers(init?.headers) });
    return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...extraHeaders } });
  }) as typeof fetch;
  return { f, seen };
}

test("ward pass header is sent on every request", async () => {
  const { f, seen } = recorder(200, {}, { decision: "allow" });
  const pf = wardPassFetch(PASS, f);
  const r = await postJson(pf, "https://promptshield.grindfree.net/v1/screen", { content: "hi" }, { service: "promptshield" });
  assert.equal(r.decision, "allow");
  assert.equal(seen[0].headers.get("x-ward-pass"), PASS);
  assert.equal(seen[0].headers.get("content-type"), "application/json");
});

test("invalid pass token is a config error that names the pay page", () => {
  assert.throws(() => wardPassFetch("wp_short"), (e: unknown) => e instanceof GuardConfigError && /wardpass\.grindfree\.net\/pay/.test((e as Error).message));
});

test("402 with pass error and no wallet gives an actionable GuardError", async () => {
  const { f } = recorder(402, { "x-ward-pass-error": "insufficient_balance" }, { error: "payment required" });
  const pf = wardPassFetch(PASS, f);
  await assert.rejects(
    postJson(pf, "https://wireshield.grindfree.net/v1/scan", {}, { service: "wireshield" }),
    (e: unknown) => e instanceof GuardError && /insufficient_balance/.test((e as Error).message) && /\/pay/.test((e as Error).message),
  );
});

test("402 on pass falls back to the wallet fetch once when one is configured", async () => {
  const { f } = recorder(402, { "x-ward-pass-error": "insufficient_balance" });
  const fb = recorder(200, {}, { decision: "allow" });
  const pf = wardPassFetch(PASS, f, fb.f as any);
  const r = await postJson(pf, "https://toolguard.grindfree.net/v1/evaluate", {}, { service: "toolguard" });
  assert.equal(r.decision, "allow");
  assert.equal(fb.seen.length, 1);
  assert.equal(fb.seen[0].headers.get("x-ward-pass"), null, "fallback must not resend the pass");
});

test("createPaidFetch: missing both methods mentions WARD_PASS and the pay page", () => {
  const saved = { ...process.env };
  for (const k of ["WARD_PASS", "GRINDFREE_WARD_PASS", "X402_PRIVATE_KEY", "PRIVATE_KEY", "EVM_PRIVATE_KEY"]) delete process.env[k];
  try {
    assert.throws(() => createPaidFetch({}), (e: unknown) => e instanceof GuardConfigError && /WARD_PASS/.test((e as Error).message) && /\/pay/.test((e as Error).message));
    process.env.WARD_PASS = ` ${PASS} `;
    assert.equal(readWardPass(), PASS);
    assert.equal(typeof createPaidFetch({}), "function");
    assert.ok(createGuard({}));
  } finally {
    process.env = saved;
  }
});

test("explicit wardPass option works without env or key", () => {
  const saved = { ...process.env };
  for (const k of ["WARD_PASS", "GRINDFREE_WARD_PASS", "X402_PRIVATE_KEY", "PRIVATE_KEY", "EVM_PRIVATE_KEY"]) delete process.env[k];
  try {
    assert.equal(typeof createPaidFetch({ wardPass: PASS }), "function");
  } finally {
    process.env = saved;
  }
});
