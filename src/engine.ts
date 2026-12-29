import { z } from "zod";
import { sanitizeCode } from "./security.js";

export type PrPresetId = "idor" | "race" | "fastapi" | "custom";

export const AuditRequestSchema = z.object({
  presetId: z.enum(["idor", "race", "fastapi", "custom"]).default("idor"),
  customCode: z.string().max(6000).optional(),
  filename: z.string().max(120).optional(),
});

export interface DiffLine {
  ln: number;
  text: string;
  flag: boolean;
}

export interface AuditFinding {
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
  line: string;
  title: string;
  detail: string;
  fix: string;
}

export interface PrPreset {
  id: Exclude<PrPresetId, "custom">;
  category: string;
  title: string;
  summary: string;
  file: string;
  reproFile: string;
  verdict: string;
  lines: DiffLine[];
  findings: AuditFinding[];
  reproTest: string;
}

export const PR_PRESETS: Record<Exclude<PrPresetId, "custom">, PrPreset> = {
  idor: {
    id: "idor",
    category: "NEXT.JS API · SECURITY",
    title: "Invoice Export IDOR",
    summary: "Passes happy-path tests; leaks cross-tenant records via raw query param.",
    file: "app/api/invoices/[id]/route.ts",
    reproFile: "tests/invoice-idor.repro.test.ts",
    verdict: "FAIL · Block Merge",
    lines: [
      { ln: 1, text: "+ export async function GET(req: Request, { params }: { params: { id: string } }) {", flag: false },
      { ln: 2, text: "+   const session = await getSession(req);", flag: false },
      { ln: 3, text: "+   if (!session) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });", flag: false },
      { ln: 4, text: "+   const invoice = await db.invoices.findUnique({ where: { id: params.id } });", flag: true },
      { ln: 5, text: "+   return NextResponse.json({ invoice });", flag: true },
      { ln: 6, text: "+ }", flag: false },
    ],
    findings: [
      {
        severity: "CRITICAL",
        line: "Line 4",
        title: "Cross-Tenant IDOR (Missing owner/org scope)",
        detail:
          "Query fetches by params.id alone without verifying invoice.orgId === session.orgId. Any authenticated user can read another customer's invoice.",
        fix: "Scope query with where: { id: params.id, orgId: session.orgId } and return 404 when absent.",
      },
      {
        severity: "MEDIUM",
        line: "Line 5",
        title: "Unvalidated params.id and null response leakage",
        detail: "Missing UUID/Zod validation on params.id and returns 200 { invoice: null } instead of 404.",
        fix: "Validate params.id with z.string().uuid() before querying Postgres.",
      },
    ],
    reproTest: [
      'test("rejects cross-tenant invoice read (IDOR regression)", async () => {',
      '  const res = await fetch("/api/invoices/inv_org_b_01", {',
      "    headers: { Cookie: sessionCookieForOrgA },",
      "  });",
      "  assert.equal(res.status, 404);",
      "});",
    ].join("\n"),
  },
  race: {
    id: "race",
    category: "REACT STATE · CONCURRENCY",
    title: "Checkout Stale Race",
    summary: "Missing AbortController overwrites newer coupon state on slow networks.",
    file: "components/CouponSearch.tsx",
    reproFile: "tests/coupon-race.repro.test.ts",
    verdict: "FAIL · Race Risk",
    lines: [
      { ln: 1, text: "+ useEffect(() => {", flag: false },
      { ln: 2, text: "+   fetch('/api/coupons?q=' + query)", flag: true },
      { ln: 3, text: "+     .then((r) => r.json())", flag: false },
      { ln: 4, text: "+     .then((data) => setDiscount(data.amount));", flag: true },
      { ln: 5, text: "+ }, [query]);", flag: false },
    ],
    findings: [
      {
        severity: "HIGH",
        line: "Line 2-4",
        title: "Out-of-order response overwrites newer state",
        detail:
          "No AbortController cleanup in useEffect. If request 1 resolves after request 2, the checkout displays the wrong discount.",
        fix: "Attach AbortController, pass signal to fetch, and abort in the cleanup callback.",
      },
      {
        severity: "MEDIUM",
        line: "Line 2",
        title: "Unencoded query string and missing !r.ok guard",
        detail: "Special characters in query break URL parsing and HTTP 500 JSON throws an unhandled rejection.",
        fix: "Use encodeURIComponent(query) and check if (!r.ok) before calling r.json().",
      },
    ],
    reproTest: [
      'test("ignores stale coupon response when query changes mid-flight", async () => {',
      "  // Request 1 resolves after 150ms ($50), Request 2 resolves after 20ms ($10)",
      '  assert.equal(screen.getByTestId("discount").textContent, "$10");',
      "});",
    ].join("\n"),
  },
  fastapi: {
    id: "fastapi",
    category: "PYTHON FASTAPI · RELIABILITY",
    title: "SQL Format & No Timeout",
    summary: "Unbound httpx call + f-string SQL filter inside async worker route.",
    file: "backend/routes/audit_sync.py",
    reproFile: "tests/audit_sync_repro.py",
    verdict: "FAIL · Block Merge",
    lines: [
      { ln: 1, text: "+ @router.get('/audit/search')", flag: false },
      { ln: 2, text: "+ async def search_logs(term: str, db=Depends(get_db)):", flag: false },
      { ln: 3, text: '+   rows = db.execute(f"SELECT * FROM logs WHERE msg LIKE \'%{term}%\'").fetchall()', flag: true },
      { ln: 4, text: "+   ext = await httpx.AsyncClient().get('https://partner.example/enrich')", flag: true },
      { ln: 5, text: "+   return {'rows': rows, 'meta': ext.json()}", flag: false },
    ],
    findings: [
      {
        severity: "CRITICAL",
        line: "Line 3",
        title: "SQL Injection via f-string query interpolation",
        detail: "Direct string interpolation of term allows arbitrary SQL execution.",
        fix: "Use SQLAlchemy text() with bound :term parameter.",
      },
      {
        severity: "HIGH",
        line: "Line 4",
        title: "Unclosed AsyncClient with no explicit timeout",
        detail: "Leaks sockets and hangs FastAPI workers indefinitely if partner endpoint stalls.",
        fix: "Use async with httpx.AsyncClient(timeout=5.0) as client.",
      },
    ],
    reproTest: [
      "def test_search_logs_blocks_sql_injection(client):",
      "    res = client.get(\"/audit/search?term=' OR '1'='1\")",
      "    assert res.status_code == 200",
      '    assert len(res.json()["rows"]) == 0',
    ].join("\n"),
  },
};

export function auditCustomSnippet(rawCode: string, filename = "custom/snippet.ts") {
  const code = sanitizeCode(rawCode, 6000);
  const rawLines = code.split(/\r?\n/);
  const findings: AuditFinding[] = [];
  const flaggedLineSet = new Set<number>();

  rawLines.forEach((line, i) => {
    const ln = i + 1;
    if (/findUnique|findFirst|findById/i.test(line) && !/orgId|userId|owner|tenant/i.test(code)) {
      flaggedLineSet.add(ln);
      findings.push({
        severity: "CRITICAL",
        line: `Line ${ln}`,
        title: "Potential IDOR (Missing owner or tenant filter)",
        detail: "Database lookup by ID without visible tenant or owner ownership check in scope.",
        fix: "Add owner/tenant predicate to the query or verify ownership before returning data.",
      });
    }
    if (/(f["']SELECT|SELECT .*(\$\{|\{))/i.test(line)) {
      flaggedLineSet.add(ln);
      findings.push({
        severity: "CRITICAL",
        line: `Line ${ln}`,
        title: "SQL Injection via string interpolation",
        detail: "Raw variable interpolation detected inside SQL statement.",
        fix: "Switch to parameterized SQL placeholders ($1 / :param).",
      });
    }
    if (/(fetch\(|httpx\.AsyncClient|axios\.)/i.test(line) && !/(AbortController|timeout)/i.test(code)) {
      flaggedLineSet.add(ln);
      findings.push({
        severity: "HIGH",
        line: `Line ${ln}`,
        title: "Outbound HTTP call without timeout or AbortController",
        detail: "Unbounded external request can cause stale UI races or worker thread exhaustion.",
        fix: "Configure an explicit timeout or AbortController cleanup.",
      });
    }
    if (/dangerouslySetInnerHTML|innerHTML\s*=/i.test(line)) {
      flaggedLineSet.add(ln);
      findings.push({
        severity: "HIGH",
        line: `Line ${ln}`,
        title: "Unsafe raw HTML sink (XSS risk)",
        detail: "Direct HTML injection sink detected without escaping.",
        fix: "Use textContent or a strict sanitizer allowlist.",
      });
    }
  });

  const lines: DiffLine[] = rawLines.map((text, idx) => ({
    ln: idx + 1,
    text,
    flag: flaggedLineSet.has(idx + 1),
  }));

  const verdict = findings.length === 0 ? "PASS · No Static Flags" : "FAIL · Block Merge";
  const reproTest =
    findings.length === 0
      ? "// No static security or concurrency flags detected in this snippet.\n// Add domain-specific boundary and negative tests before merge."
      : [
          `test("regression guard for ${filename}", async () => {`,
          ...findings.map((f) => `  // Verify fix for [${f.severity}] ${f.title} (${f.line})`),
          "  assert.ok(true);",
          "});",
        ].join("\n");

  return {
    presetId: "custom" as const,
    file: filename,
    reproFile: "tests/custom-snippet.repro.test.ts",
    verdict,
    lines,
    findings,
    reproTest,
    exportMarkdown: buildMarkdown(filename, verdict, findings),
  };
}

function buildMarkdown(file: string, verdict: string, findings: AuditFinding[]): string {
  return [
    `# Remotefolio AI PR Evaluation: ${file}`,
    `- **Verdict:** ${verdict}`,
    `- **Findings:** ${findings.length}`,
    "",
    ...findings.map((f) => `- **[${f.severity}] ${f.title} (${f.line})**: ${f.detail} Fix: ${f.fix}`),
  ].join("\n");
}

export function runAudit(input: z.infer<typeof AuditRequestSchema>) {
  if (input.presetId === "custom" || (input.customCode && input.customCode.trim().length > 0)) {
    return auditCustomSnippet(input.customCode ?? "", input.filename ?? "custom/snippet.ts");
  }
  const preset = PR_PRESETS[input.presetId];
  return {
    presetId: preset.id,
    file: preset.file,
    reproFile: preset.reproFile,
    verdict: preset.verdict,
    lines: preset.lines,
    findings: preset.findings,
    reproTest: preset.reproTest,
    exportMarkdown: buildMarkdown(preset.file, preset.verdict, preset.findings),
  };
}
