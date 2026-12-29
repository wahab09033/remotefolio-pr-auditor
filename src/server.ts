import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AuditRequestSchema, PR_PRESETS, runAudit } from "./engine.js";
import {
  applySecurityHeaders,
  assertNoPrototypePollution,
  assertSameOrigin,
  HttpError,
  readRawBody,
} from "./security.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function resolvePublicHtmlPath(): string {
  const candidates = [
    path.resolve(__dirname, "../public/index.html"),
    path.resolve(process.cwd(), "public/index.html"),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new HttpError(500, "UI shell not found.");
}

function sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(payload));
}

async function parseJsonBody(req: http.IncomingMessage & { body?: unknown }): Promise<unknown> {
  if (req.body !== undefined) {
    assertNoPrototypePollution(JSON.stringify(req.body));
    return req.body;
  }
  const raw = await readRawBody(req);
  assertNoPrototypePollution(raw);
  return raw ? JSON.parse(raw) : {};
}

export default async function handleRequest(
  req: http.IncomingMessage & { body?: unknown },
  res: http.ServerResponse
): Promise<void> {
  applySecurityHeaders(res);

  try {
    const rawUrl = req.url ?? "/";
    if (rawUrl.includes("..") || rawUrl.toLowerCase().includes("%2e%2e")) {
      throw new HttpError(400, "Invalid request path.");
    }
    const url = new URL(rawUrl, `http://${req.headers.host ?? "127.0.0.1"}`);
    const pathname = url.pathname;

    if ((req.method === "GET" || req.method === "HEAD") && pathname === "/") {
      const html = fs.readFileSync(resolvePublicHtmlPath(), "utf8");
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
      });
      res.end(req.method === "HEAD" ? "" : html);
      return;
    }

    if (req.method === "GET" && pathname === "/api/prs") {
      const initial = runAudit({ presetId: "idor" });
      return sendJson(res, 200, {
        presets: Object.values(PR_PRESETS).map((p) => ({
          id: p.id,
          category: p.category,
          title: p.title,
          summary: p.summary,
        })),
        audit: initial,
      });
    }

    if (req.method === "POST" && pathname === "/api/audit") {
      assertSameOrigin(req);
      const bodyObj = await parseJsonBody(req);
      const parsed = AuditRequestSchema.safeParse(bodyObj);
      if (!parsed.success) {
        throw new HttpError(400, parsed.error.issues.map((i) => i.message).join("; "));
      }
      const audit = runAudit(parsed.data);
      return sendJson(res, 200, { audit });
    }

    return sendJson(res, 404, { error: "Not found." });
  } catch (err) {
    if (err instanceof HttpError) {
      return sendJson(res, err.status, { error: err.message });
    }
    return sendJson(res, 500, { error: "Internal server error." });
  }
}

export function createRemotefolioServer(): http.Server {
  return http.createServer(handleRequest);
}

const port = Number(process.env.PORT ?? 3490);
if (
  !process.env.VERCEL &&
  (import.meta.url === `file://${process.argv[1]}` ||
    process.argv[1]?.endsWith("server.ts"))
) {
  const server = createRemotefolioServer();
  server.listen(port, "127.0.0.1", () => {
    console.log(`Remotefolio PR Auditor listening at http://127.0.0.1:${port}`);
  });
}
