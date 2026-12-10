# ProofGate

**Deterministic Context-Aware Security Gate & Exploit-Verified Remediation Platform** for JavaScript and TypeScript backends (Express & Next.js App Router).

- Full specification & 2-person parallel roadmap: [`docs/PRD.md`](./docs/PRD.md)
- Local Postgres + Redis stack: `docker compose up -d`

## Quick Start (After Cloning)

```bash
pnpm install
pnpm typecheck
```

## Monorepo Layout

- `packages/types` — Shared Zod schemas, IR contracts, and plugin interfaces (`LanguageAdapter`, `SandboxRunner`, `LLMProvider`)
- `packages/core` — Incremental `ts.TypeChecker` CFG, Tarjan SCC, 4-state taint lattice, bounded diff BFS, AST-hashed decision memory
- `packages/verifier` — Isolated `git worktree` / `--network=none` Docker sandbox (`FAIL -> PATCH -> PASS`) + bounded advisory AI
- `packages/server` — Fastify PR webhook API, Redis deduplication, BullMQ workers, PostgreSQL outbox relay, SSE streamer
- `packages/cli` — `npx proofgate` CLI, pre-commit hook, and GitHub Action entrypoint
- `packages/lsp` & `packages/vscode-ext` — Persistent Language Server & VS Code / Cursor extension
- `packages/web` — Next.js homepage, interactive demo, and 3-tab dashboard
- `benchmarks/` & `tests/` — Vulnerable fixtures, historical CVE evaluation suite, and resilience chaos tests
