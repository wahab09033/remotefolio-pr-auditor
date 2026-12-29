import test from "node:test";
import assert from "node:assert/strict";
import { createRemotefolioServer } from "../src/server.js";
import { runAudit } from "../src/engine.js";

test("preset IDOR audit flags cross-tenant lookup and generates repro test", () => {
  const res = runAudit({ presetId: "idor" });
  assert.equal(res.verdict, "FAIL · Block Merge");
  assert.ok(res.findings.some((f) => f.severity === "CRITICAL" && /IDOR/i.test(f.title)));
  assert.match(res.reproTest, /404/);
});

test("custom snippet scanner flags SQL injection and missing fetch timeout", () => {
  const res = runAudit({
    presetId: "custom",
    filename: "routes/export.py",
    customCode: [
      'rows = db.execute(f"SELECT * FROM orders WHERE user = {uid}")',
      'data = await httpx.AsyncClient().get("https://api.example/v1")',
    ].join("\n"),
  });
  assert.equal(res.verdict, "FAIL · Block Merge");
  assert.equal(res.findings.length, 2);
  assert.ok(res.lines[0].flag);
  assert.ok(res.lines[1].flag);
});

test("HTTP server enforces security headers, CSRF origin, prototype pollution, path traversal, and live audit API", async () => {
  const server = createRemotefolioServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr !== "string");
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const homeRes = await fetch(`${baseUrl}/`);
    assert.equal(homeRes.status, 200);
    assert.equal(homeRes.headers.get("x-frame-options"), "DENY");
    assert.equal(homeRes.headers.get("x-content-type-options"), "nosniff");
    assert.ok(homeRes.headers.get("content-security-policy")?.includes("frame-ancestors 'none'"));

    const travRes = await fetch(`${baseUrl}/..%2F..%2Fetc/passwd`);
    assert.equal(travRes.status, 400);

    const csrfRes = await fetch(`${baseUrl}/api/audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "https://evil.example",
      },
      body: JSON.stringify({ presetId: "race" }),
    });
    assert.equal(csrfRes.status, 403);

    const protoRes = await fetch(`${baseUrl}/api/audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: baseUrl,
      },
      body: '{"__proto__":{"polluted":true}}',
    });
    assert.equal(protoRes.status, 400);

    const okRes = await fetch(`${baseUrl}/api/audit`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: baseUrl,
      },
      body: JSON.stringify({ presetId: "fastapi" }),
    });
    assert.equal(okRes.status, 200);
    const json = (await okRes.json()) as { audit: { findings: unknown[] } };
    assert.equal(json.audit.findings.length, 2);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
