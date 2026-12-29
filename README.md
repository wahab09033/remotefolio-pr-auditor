# Remotefolio AI PR Edge-Case & Security Auditor

Full-stack code evaluation workbench built in TypeScript and Node.js. Audits AI-generated pull requests for silent failure modes that pass happy-path tests (cross-tenant IDOR, React state race conditions, SQL interpolation, missing timeouts) and generates runnable reproduction tests plus Markdown engineering review notes.

- **Live Demo:** https://remotefolio-pr-auditor.vercel.app

## Local Development

```bash
npm install
npm run typecheck
npm test
npm run dev
```
