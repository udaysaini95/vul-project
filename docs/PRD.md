# ProofGate — Product Requirements & Engineering Reference Document (PRD)

> **Product Name:** **ProofGate** *(Deterministic Context-Aware Security Gate & Exploit-Verified Remediation Platform)*  
> **Why This Name:** Short, memorable in interviews, works cleanly as a CLI (`npx proofgate`), config folder (`.proofgate/`), and GitHub Check Run (`ProofGate Security Gate`), and immediately communicates its core differentiator: **proving** security fixes rather than guessing.  
> **Document Purpose:** Single source of truth for **Developer 1** and **Developer 2** over Weeks 1–14. Refer to this document whenever you need exact file paths, contracts, algorithms, technology rationales, parallel task breakdowns, or troubleshooting steps.

---

## 1. Introduction & Product Vision

### 1.1 Problem Statement
Modern JS/TS engineering teams (and developers coding with Cursor, Copilot, or Claude) ship Express and Next.js backend routes rapidly. Existing security tools fail them in four ways:
1. **Late feedback:** CI scanners (CodeQL/Snyk) run minutes after push or deployment, breaking flow.
2. **Alert fatigue:** Single-file linters (ESLint security plugins) lack cross-file context and flag unreachable or already-authenticated code.
3. **Unreliable pure-LLM reviewers:** AI bots hallucinate, miss cross-file middleware order, suggest patches that fail type-checking/tests, and can be tricked by misleading code comments (`// sanitized upstream`).
4. **Brittle suppressions:** `// eslint-disable-next-line` comments stay silent forever even after future edits re-introduce a vulnerability.

### 1.2 Product Solution
**ProofGate** is a dual-plane developer platform:
- **Local Plane (`<400ms`):** An LSP IDE extension (VS Code/Cursor) and CLI pre-commit hook (`git add`) powered by `ts.TypeChecker` CFG/taint analysis, bounded diff BFS, and AST-hashed decision memory.
- **Cloud / PR Plane:** A Fastify + PostgreSQL + Redis/BullMQ GitHub PR verification backend and Next.js 3-Tab Dashboard that orchestrates isolated `FAIL -> PATCH -> PASS` exploit-test verification, idempotent PR comments, and SARIF 2.1.0 annotations.

### 1.3 Target Users & Success Metrics
- **Primary Users:** JS/TS backend developers, MERN/Next.js indie hackers, startup teams, hackathon/student teams, and AI-assisted builders.
- **Target Adoption Goal:** 20–100 genuine users (VS Code installs + `npx proofgate` / GitHub Action users + opt-in pilot repos).
- **Engineering Benchmarks to Measure (Never Fabricate):**
  - Staged-diff median scan latency (`<400ms` target)
  - False-positive reduction vs. raw ESLint-security / single-file rules
  - True-positive recall on 15–20 real OSS repos + historical pre-patch CVEs (`nocodb`, `directus`, `juice-shop`, `dvna`, `NodeGoat`)
  - Adversarial comment survival rate (Pure-LLM vs. ProofGate)
  - Verified fix pass rate (`VERIFIED` + `TYPE_AND_RESCAN_VERIFIED`)
  - PR webhook throughput & p95 latency under `k6` load testing.

### 1.4 Explicit Non-Goals (Scope Guardrails)
Do **not** build in v1: Python/Java/Go language parsers (stub only the `LanguageAdapter` interface), blockchain-style hash-chain ledgers, enterprise 2-person compliance workflows, runtime production WAFs, or Kubernetes/Kafka clusters.

---

## 2. Technology Stack & Justification ("Why X and Why NOT Y")

| Layer | Chosen Technology | Why We Chose It | Why NOT Alternatives |
| :--- | :--- | :--- | :--- |
| **Static Parsing & Semantics** | **`typescript` Compiler API (`ts.TypeChecker`)** | Native JS/TS, zero C++ binary build issues on Windows/Mac, parses both `.js` and `.ts`, resolves cross-file imports, types, and class methods accurately. | **Regex:** Broken by comments/formatting. **ESLint:** Single-file focus. **`tree-sitter`:** Needs native/WASM bindings and lacks built-in TS type resolution (`getTypeAtLocation`). *(Keep `LanguageAdapter` interface so `tree-sitter` plugs in for Python in v2.)* |
| **Monorepo & Language** | **TypeScript + `pnpm` workspaces** | Engine, CLI, LSP, VS Code ext, PR server, and Next.js web share exact `packages/types` Zod contracts with zero IPC translation. `pnpm` installs fast and isolates workspace dependencies strictly. | **Python core + TS extension:** Forces 2 languages, complex IPC, and dual-runtime friction (`pip` + `node`) for users. **Polyrepo:** Breaks shared-contract velocity between 2 developers. |
| **Backend API Framework** | **Fastify (Modular Monolith)** | Fast JSON schema validation, low overhead, native TypeScript ergonomics, clean plugin encapsulation per domain module (`webhooks`, `scans`, `decisions`, `sse`), easy to reason about. | **Express:** Lacks built-in schema validation/lifecycle plugins and has slower raw throughput. **NestJS:** Heavy decorator/DI boilerplate slows down a 2-person 12-week backend build. **Microservices:** Premature network overhead for 2 devs. |
| **Primary Database** | **PostgreSQL 16** | Declarative monthly **range partitioning**, **JSONB + GIN indexes** for attack paths, **ACID transactions** for the Outbox (`SKIP LOCKED`), and relational integrity across repos/scans/findings/decisions. | **MongoDB:** Weak multi-table transactional guarantees for the Outbox pattern and weaker analytical/partitioned filtering across scans & findings. |
| **Cache, Dedup & Queues** | **Redis 7 + BullMQ** | Sub-millisecond policy cache, atomic Lua rate limiting, atomic PR-commit superseding (`pr:active:{repo}:{pr}`), and reliable BullMQ job queues with retries, concurrency caps, and DLQ. | **Kafka / RabbitMQ:** Operational overkill for this throughput; Kafka doesn't give you key-value caching, TTLs, or atomic Lua deduplication, forcing you to run Redis anyway. |
| **Sandboxed Verification** | **Ephemeral `git worktree` (local) + Docker `--network=none` (server)** | Local `git worktree` + junctioned `node_modules` boots in `<1s` on developer laptops; Docker (`--network=none`, `--memory=512m`, `--cap-drop=ALL`) safely isolates untrusted PR test execution in the cloud. | **Running `eval`/tests directly in workspace:** Corrupts user uncommitted edits and exposes `.env`/host secrets. **Firecracker/gVisor VMs:** Excessive infra complexity on student VPS budgets. |
| **IDE Integration** | **`vscode-languageserver` (LSP)** | Persistent in-memory `ts.createIncrementalProgram` avoids 3s cold-starts per save; single daemon works in VS Code, Cursor, Windsurf, and Neovim. | **Spawning CLI per save:** 2–4s cold-start lag freezes typing/editing UX. |
| **AI Layer** | **Provider Interface (`Ollama` local / `Gemini` or `Groq` API) + `zod`** | Lightweight, zero magic abstractions, strict 8s timeouts, strict JSON schema parsing, complete offline deterministic fallback. | **LangChain / heavy agent frameworks:** Unnecessary abstraction layers, obscures prompts/timeouts, adds bloat and version churn. |
| **Frontend** | **Next.js (App Router) + Tailwind + `shadcn/ui` + React Flow** | Fast to build, Vercel free hosting, server/client separation, React Flow visualizes `Route -> Auth -> Sink` graphs cleanly. | **Plain SPA / Custom CSS:** Slower UI assembly, taking valuable time away from backend depth. |
| **Observability** | **Pino + OpenTelemetry + Prometheus `/metrics` + `k6`** | Structured JSON correlation (`traceId`, `scanId`), end-to-end span tracing (`webhook -> queue -> worker -> sandbox`), real load-test proof. | **Console.log only:** Impossible to debug async queue/worker bottlenecks or prove performance in interviews. |

---

## 3. Complete Monorepo File Structure

Build inside `c:\Users\hp\Desktop\ai-6\vul-project`:

```text
vul-project/
├── .github/
│   └── workflows/
│       ├── ci.yml                         # Typecheck, unit tests, resilience tests on every PR
│       └── proofgate-action-template.yml  # Reusable GitHub Action workflow for external users
├── docs/
│   ├── decisions/
│   │   ├── ADR-001-ts-typechecker-and-bfs.md
│   │   ├── ADR-002-deterministic-gate-advisory-ai.md
│   │   └── ADR-003-dual-plane-and-outbox.md
│   └── API_CONTRACTS.md
├── benchmarks/
│   ├── fixtures/                          # Synthetic Express + Next.js App Router + adversarial comment apps
│   ├── historical-cves/                   # Scripts testing nocodb@3ec82824, directus@ff53d3e6^, dvna, juice-shop
│   ├── adversarial-llm-eval.ts            # Pure-LLM vs ProofGate under comment prompt-injection
│   ├── k6-webhook-load.js                 # 500-concurrent webhook & SSE stress test
│   └── run-benchmarks.ts                  # Generates Precision, Recall, p50/p95 latency report
├── tests/
│   └── resilience/                        # Syntax error, circular call, no-tsconfig, non-git, OOM/timeout, corrupt cache
├── packages/
│   ├── types/                             # [SHARED CONTRACT] Frozen first in Week 1
│   │   ├── package.json
│   │   └── src/
│   │       ├── index.ts
│   │       ├── ir.ts                      # FileIR, RouteNode, GuardNode, CallEdge, SinkNode, TaintLattice
│   │       ├── finding.ts                 # Finding, AttackPathStep, CvssVector, GateStatus
│   │       ├── decision.ts                # DecisionRecord (schemaVersion: 1), DriftStatus
│   │       ├── verification.ts            # VerificationResult, SandboxRunner, LLMProvider interfaces
│   │       └── events.ts                  # OutboxEvent, SSEProgressEvent, WebhookPayload
│   │
│   ├── core/                              # [MEMBER 1] Pure Offline Analysis Engine
│   │   ├── package.json
│   │   └── src/
│   │       ├── index.ts                   # Main analyzeRepo() & analyzeStagedDiff() entrypoints
│   │       ├── adapters/
│   │       │   ├── language-adapter.ts    # Pluggable LanguageAdapter interface
│   │       │   ├── ts-program.ts          # Incremental ts.TypeChecker + zero-config fallback + partial AST recovery
│   │       │   └── sarif-importer.ts      # Optional npm audit / Semgrep SARIF merger
│   │       ├── indexers/
│   │       │   ├── express-recognizer.ts  # 2-pass router mounting + statement-order middleware tracker
│   │       │   ├── nextjs-recognizer.ts   # App Router route.ts + "use server" Server Actions
│   │       │   └── call-graph.ts          # Cross-file import/symbol graph + Tarjan SCC condenser
│   │       ├── analysis/
│   │       │   ├── cfg-builder.ts         # Basic-block CFG + early-return auth dominance
│   │       │   ├── taint-lattice.ts       # 4-state field-sensitive lattice + sanitizer cancellation
│   │       │   ├── summary-engine.ts      # Bottom-up SCC fixpoint & function taint transfer summaries
│   │       │   ├── context-planner.ts     # git diff --cached parser + bounded bidirectional BFS (maxFiles=40)
│   │       │   ├── rules/                 # sqli, nosqli, auth, ssrf, cmd-exec, path-traversal, redirect, idor, secrets, config
│   │       │   └── cvss.ts                # Deterministic CVSS 3.1 vector & score calculator
│   │       ├── memory/
│   │       │   ├── ast-normalizer.ts      # Canonical AST serializer + SHA-256 structural hasher
│   │       │   └── decision-store.ts      # .proofgate/decisions.json reader/writer + drift detection
│   │       ├── cache/
│   │       │   └── ast-cache.ts           # SHA-256 content-addressed file summary cache + atomic rename + corruption recovery
│   │       └── reporters/
│   │           ├── sarif.ts               # SARIF 2.1.0 generator
│   │           └── markdown.ts            # Idempotent PR comment Markdown formatter
│   │
│   ├── verifier/                          # [MEMBER 2] Sandbox & Bounded Advisory AI
│   │   ├── package.json
│   │   └── src/
│   │       ├── index.ts
│   │       ├── sandbox/
│   │       │   ├── env-sanitizer.ts       # Strips sensitive env vars + timeout tree-kill
│   │       │   ├── worktree-sandbox.ts    # Ephemeral git worktree + staged diff apply + junction node_modules + reaper
│   │       │   └── docker-sandbox.ts      # --network=none container + warm deps:{lockHash} cache
│   │       ├── ai/
│   │       │   ├── llm-provider.ts        # OllamaProvider, GeminiProvider, DisabledProvider (8s timeout)
│   │       │   ├── advisory-triage.ts     # Zod-validated explainer + escalation-only gate guard
│   │       │   ├── config-profiler.ts     # `proofgate init` auth/sanitizer discovery
│   │       │   └── patch-synthesizer.ts   # Generates patch diff + supertest/vitest exploit test from AST slice
│   │       └── verify-loop.ts             # Orchestrates FAIL -> PATCH -> PASS (max 2 retries + TYPE_AND_RESCAN fallback)
│   │
│   ├── cli/                               # [MEMBER 1] CLI, Pre-Commit Hook & GitHub Action Runner
│   │   ├── package.json
│   │   └── src/
│   │       ├── bin.ts                     # `npx proofgate <cmd>` (commander)
│   │       └── commands/                  # init, scan, fix, hook, pull-decisions, ui
│   │
│   ├── server/                            # [MEMBER 2 API/Workers + MEMBER 1 SQL/Outbox Queries]
│   │   ├── package.json
│   │   └── src/
│   │       ├── api.ts                     # Fastify server entrypoint
│   │       ├── worker.ts                  # BullMQ pr-scan + sandbox-verify + outbox-relay entrypoints
│   │       ├── db/
│   │       │   ├── pool.ts                # pg Pool + keyset pagination helpers
│   │       │   ├── migrations/            # SQL migrations (partitioned scans/findings, GIN, partial outbox index)
│   │       │   └── queries/               # scans, findings, decisions, outbox (FOR UPDATE SKIP LOCKED)
│   │       ├── redis/
│   │       │   ├── client.ts
│   │       │   ├── dedup.lua              # Atomic PR-commit superseding + rate limiting
│   │       │   └── policy-cache.ts        # TTL + Pub/Sub invalidation
│   │       ├── routes/                    # webhooks.ts, auth.ts, repos.ts, scans.ts, decisions.ts, sse.ts, metrics.ts
│   │       ├── workers/                   # pr-scan-worker.ts, sandbox-worker.ts, outbox-relay.ts
│   │       ├── github/                    # @octokit/app JWT auth, idempotent PR comment, Check Runs, SARIF upload
│   │       └── telemetry/                 # pino logger + OpenTelemetry SDK + prom-client
│   │
│   ├── lsp/                               # [MEMBER 2] Persistent IDE Language Server
│   │   ├── package.json
│   │   └── src/
│   │       ├── server.ts                  # vscode-languageserver (300ms debounce, single-flight cancel, diagnostics, CodeActions)
│   │       └── bridge.ts                  # Connects LSP CodeAction to packages/verifier
│   │
│   ├── vscode-ext/                        # [MEMBER 2] VS Code / Cursor Extension Client
│   │   ├── package.json                   # Contributes commands, treeView, statusBar
│   │   └── src/
│   │       ├── extension.ts               # Spawns packages/lsp + crash watchdog
│   │       ├── status-bar.ts              # `ProofGate: BLOCK (2)` / `PASS`
│   │       └── attack-path-view.ts        # Clickable sidebar tree of Route -> Auth -> Sink
│   │
│   └── web/                               # [MEMBER 2 UI + Shared Integration] Next.js 15 App
│       ├── package.json
│       └── src/app/
│           ├── page.tsx                   # Public Homepage + Interactive Pre-loaded Attack-Path Demo + Benchmarks
│           ├── login/page.tsx             # GitHub OAuth flow
│           └── dashboard/
│               ├── page.tsx               # Tab 1: PR Scans & React Flow Attack-Path Explorer + Live SSE Sandbox
│               ├── memory/page.tsx        # Tab 2: AST-Hashed Decision Memory & Drift Queue
│               └── trends/page.tsx        # Tab 3: Latency, Block Rates, CWE Distribution, SARIF Export
│
├── docker-compose.yml                     # Local Postgres 16 + Redis 7
├── pnpm-workspace.yaml
├── tsconfig.base.json
└── package.json
```

---

## 4. Core Data Contracts & Database Architecture (Freeze Before Coding)

### 4.1 Key TypeScript Contracts (`packages/types`)
1. **`TaintState`:** `'UNTAINTED' | 'SANITIZED' | 'UNKNOWN' | 'TAINTED'` (Lattice order: `UNTAINTED < SANITIZED < UNKNOWN < TAINTED`).
2. **`FileIR`:** `{ filePath, contentHash, routes: RouteNode[], serverActions: FunctionNode[], functions: FunctionNode[], imports: ImportEdge[], secrets: SecretHit[], configIssues: ConfigIssue[] }` *(decouples `ts.TypeChecker` from rest of system)*.
3. **`Finding`:** `{ id, cwe, title, severity, cvssScore, cvssVector, status: 'newly_introduced' | 'pre_existing_relevant' | 'pre_existing_unrelated' | 'needs_human_review', filePath, startLine, endLine, astHash, attackPath: AttackPathStep[], evidence: string[], contextTrace: ContextItem[], gateAction: 'BLOCK' | 'WARN' | 'PASS' }`.
4. **`LLMProvider`:** `{ explainFinding(slice): Promise<AdvisoryResult>; synthesizeFix(slice): Promise<FixProposal>; profileRepo(files): Promise<RepoConfigSuggestion> }`. *(TypeScript guarantees `AdvisoryResult` contains ONLY `{ explanation, escalateToHuman, confidenceNote }`—no `suppress` or `cvssOverride` fields exist!)*

### 4.2 PostgreSQL Schema (`packages/server/src/db/migrations/001_init.sql`)
- `users(id UUID PK, github_id BIGINT UNIQUE, username TEXT, avatar_url TEXT, created_at TIMESTAMPTZ)`
- `repositories(id UUID PK, github_repo_id BIGINT UNIQUE, full_name TEXT, installation_id BIGINT, config_jsonb JSONB, created_at TIMESTAMPTZ)`
- `repo_members(repo_id UUID REFERENCES repositories, user_id UUID REFERENCES users, role TEXT CHECK (role IN ('admin','reviewer','viewer')), PRIMARY KEY(repo_id, user_id))`
- `scans(id UUID, repo_id UUID, pr_number INT, commit_sha TEXT, trigger_type TEXT, gate_status TEXT, duration_ms INT, files_read INT, created_at TIMESTAMPTZ, PRIMARY KEY(id, created_at)) PARTITION BY RANGE (created_at);`
  - Unique constraint on `(repo_id, commit_sha, created_at)` + index `(repo_id, created_at DESC, id DESC)` for keyset pagination.
- `findings(id UUID, scan_id UUID, repo_id UUID, cwe TEXT, severity TEXT, cvss_score NUMERIC(3,1), status TEXT, file_path TEXT, line INT, ast_hash TEXT, attack_path_jsonb JSONB, verification_status TEXT, patch_diff TEXT, created_at TIMESTAMPTZ, PRIMARY KEY(id, created_at)) PARTITION BY RANGE (created_at);`
  - Composite index `(scan_id, severity, status)` + GIN index on `attack_path_jsonb`.
- `decisions(id UUID PK, repo_id UUID, rule_cwe TEXT, file_path TEXT, symbol_name TEXT, ast_hash TEXT, decision_type TEXT, rationale TEXT, decided_by UUID, status TEXT, expires_at TIMESTAMPTZ, created_at TIMESTAMPTZ);`
  - Index `(repo_id, ast_hash, status)`.
- `outbox_events(id BIGSERIAL PK, aggregate_id UUID, event_type TEXT, payload_jsonb JSONB, status TEXT DEFAULT 'pending', attempts INT DEFAULT 0, next_retry_at TIMESTAMPTZ DEFAULT NOW(), last_error TEXT, created_at TIMESTAMPTZ DEFAULT NOW());`
  - **Partial Index:** `CREATE INDEX idx_outbox_pending ON outbox_events (next_retry_at) WHERE status = 'pending';` (keeps relay polling instant!).

---

## 5. Deep-Dive Detection & Sandbox Implementation Guide (Refer When Stuck)

### 5.1 How `packages/core` Scans Any Repository Without Breaking
1. **Fallback Compiler Setup (`ts-program.ts`):**
   - Look for `tsconfig.json`. If missing or invalid JSON, construct `{ allowJs: true, checkJs: false, target: ScriptTarget.ES2022, moduleResolution: ModuleResolutionKind.NodeNext, noEmit: true }` in memory.
   - Discover files via fast directory walk honoring `.gitignore`, skipping `node_modules`, `.next`, `dist`, `build`, `*.min.js`, and files `> 500 KB`.
   - Normalize **every path** with `path.posix` relative to repo root (`src/routes/user.ts`) so Windows `\`, CRLF, and Linux `/` never mismatch cache keys or git diffs.
2. **2-Pass Route & Middleware-Order Indexing (`express-recognizer.ts`, `nextjs-recognizer.ts`):**
   - **Pass 1:** Record every `app.use(arg...)`, `router.get/post/put/delete/patch(path, ...handlers)` with its **statement index (`orderIdx`)**, exported routers (`export default router`), Next.js `app/api/**/route.ts` HTTP exports, and `"use server"` files/functions.
   - **Pass 2:** Resolve router mounts across files using `checker.getAliasedSymbol()` (e.g., `app.use('/api/orders', authMiddleware, ordersRouter)`). A route inside `ordersRouter` inherits `authMiddleware` **only if** `authMiddleware` was passed directly to that `.use()` call OR an earlier `app.use(authMiddleware)` had `orderIdx < mountOrderIdx`.
3. **CFG & Early-Return Dominance (`cfg-builder.ts`):**
   - Split each function body into Basic Blocks (`Entry`, `IfTrue`, `IfFalse`, `Catch`, `Merge`, `Exit`).
   - If a branch checks auth (`!req.user`, `!session`, `!token`) and **terminates** (`return res.status(401)...` or `throw new UnauthorizedError()`), mark the post-branch continuation block as `authGuarded = true`!
4. **Tarjan SCC + Bottom-Up Summaries (`call-graph.ts`, `summary-engine.ts`):**
   - Build directed `CallGraph` (`callerFnId -> calleeFnId`) across files using `ts.TypeChecker`.
   - Run **Tarjan's Strongly Connected Components** (`O(V + E)`) to group recursive cycles into SCCs and iterate in **reverse topological order** (callees before callers).
   - For each function, run worklist fixpoint over its CFG (capped at `10` iterations per loop/SCC to guarantee termination!) to emit a `FunctionSummary`:
     - `paramToSink[paramIdx] -> SinkType[]`
     - `paramToReturn[paramIdx] -> boolean`
     - `unconditionalSink -> SinkType[]`
   - Clear taint (`-> SANITIZED`) when passing through: `Number()`, `parseInt()`, `zod.parse()`, `validator.*`, parameterized SQL placeholders (`$1`, `?`, Prisma `$queryRaw` tagged template), or `path.resolve(base, x).startsWith(path.resolve(base))`.
   - Escalate dynamic property calls (`handlers[taintedKey](...)`) to `UNKNOWN` -> `needs_human_review`.
5. **Bounded Diff Context Planner (`context-planner.ts`):**
   - Run `git diff --cached --unified=0` (or `git diff base...head` in PR mode). If `.git` is missing, gracefully switch to `--full`.
   - Map changed lines to AST function/route nodes, then run bidirectional BFS (upward to routes/auth; downward through call summaries to sinks) capped at `maxFiles = 40, maxDepth = 5`, logging a reason string for every file included.
6. **AST-Hashed Decision Memory (`ast-normalizer.ts`, `decision-store.ts`):**
   - Walk the AST subtree of the vulnerable function/route, strip trivia/comments/locations, emit canonical node-kind + operator tokens (`FunctionDecl(Param(x), Call(PropertyAccess(db,query), TemplateSpan(Id(x))))`), and SHA-256 hash it.
   - On scan: match `(ruleCwe, astHash)` against `.proofgate/decisions.json` (or Postgres). If `(filePath, symbolName, ruleCwe)` matches an old decision whose `astHash` differs, flip status to **`suspended_drift`** and surface the finding!

### 5.2 How `packages/verifier` Runs Safe `FAIL -> PATCH -> PASS` Loops
1. **Worktree Setup (`worktree-sandbox.ts`):**
   - Startup reaper scans `.proofgate/worktrees/` and prunes orphaned folders older than 10 minutes.
   - Create `.tracegate/worktrees/<uuid>` via `git worktree add --detach <dir> HEAD`.
   - Apply staged changes inside the worktree (`git diff --cached | git apply --allow-empty`).
   - Symlink `node_modules` read-only (`fs.symlinkSync(src, dst, 'junction')` on Windows) so tests boot in `<1s` without `npm install`.
2. **Hardened Execution (`env-sanitizer.ts`, `docker-sandbox.ts`):**
   - Strip all env vars except `{ PATH, NODE_ENV: 'test', TZ: 'UTC' }`.
   - Enforce `15_000 ms` timeout with recursive process-tree kill (or Docker `--network=none --memory=512m --cpus=0.5 --pids-limit=64 --read-only`).
3. **3-Step Verification (`verify-loop.ts`):**
   - **Step A:** AI/template generates a `supertest`/`vitest` exploit test + candidate fix diff from the bounded AST slice. Write exploit test into sandbox → run → **MUST FAIL** (proves bug is real).
   - **Step B:** Apply candidate patch inside sandbox → run `tsc --noEmit` + existing repo tests + exploit test → **ALL MUST PASS** + `packages/core` rescan returns **0 findings**.
   - **Step C (Fallback):** If existing tests crash due to missing external Postgres/Redis (`ECONNREFUSED`), still verify `tsc --noEmit` + rescan clean → label honestly as **`TYPE_AND_RESCAN_VERIFIED`**. If patch breaks compilation/tests, feed stderr back to AI (max `2` retries) before returning **`REJECTED`**.
   - Always remove worktree/container in `try/finally` + `SIGINT`/`SIGTERM` handlers.

---

## 6. Member-Wise Parallel Step-by-Step Build Plan (Weeks 1–14)

**Zero-Blocking Rule:** Complete **Phase 0 (Days 1–3)** together, freeze `packages/types` + sample JSON fixtures, and then run **Member 1** and **Member 2** tracks completely in parallel!

### Phase 0: Pre-Build Research & Monorepo Setup (Days 1–5 — BOTH TOGETHER)
- **Step 0.1:** Initialize Git (`main` protected, PR template, `.github/workflows/ci.yml`), `pnpm-workspace.yaml`, `tsconfig.base.json`, `docker-compose.yml` (Postgres 16 + Redis 7).
- **Step 0.2:** Research Spikes in `research/`: (M1 spikes `ts.TypeChecker` cross-file symbol resolution & Express/Next ASTs; M2 spikes `git worktree` + Windows `junction` + Docker `--network=none` + `smee.io` webhook tunnel).
- **Step 0.3:** Clone corpus into local `benchmarks/corpus/` (`appsecco/dvna`, `juice-shop/juice-shop`, `OWASP/NodeGoat`, `nocodb@3ec82824`) + create 1 synthetic vulnerable Express + Next.js App Router app in `benchmarks/fixtures/`.
- **Step 0.4:** Write and **freeze `packages/types`** (`IR`, `Finding`, `VerificationResult`, `DecisionRecord`, `OutboxEvent`, interfaces) + 5 mock JSON fixtures so Member 2 never waits on Member 1!

---

### Phases 1–5: Parallel Execution Matrix (Weeks 2–11)

| Phase / Weeks | **Member 1: Core Engine, CLI & Postgres Data Layer** | **Member 2: Sandbox Verifier, AI, PR Server, LSP & Web UI** | **Joint Integration Gate** |
| :--- | :--- | :--- | :--- |
| **Phase 1: Foundation** *(Weeks 2–3)* | **1.1** Build `ts-program.ts` (zero-config fallback, POSIX paths, partial-AST recovery).<br>**1.2** Build `express-recognizer.ts` (2-pass router mounting + `orderIdx` middleware tracking).<br>**1.3** Build `nextjs-recognizer.ts` (App Router `route.ts` + `"use server"` actions).<br>**1.4** Write PostgreSQL DDL migrations (`001_init.sql`: partitioned `scans`/`findings`, GIN indexes, `decisions`, `outbox_events`). | **2.1** Build `env-sanitizer.ts` + `worktree-sandbox.ts` (apply staged diff, Windows junction `node_modules`, 15s kill, orphan reaper).<br>**2.2** Build `docker-sandbox.ts` (`--network=none`, `--pids-limit=64`, warm `deps:{lockHash}` volume cache).<br>**2.3** Build `db/pool.ts`, `queries/`, and `redis/` (`dedup.lua` PR-commit superseding, sliding-window rate limiter, policy cache + Pub/Sub). | Verify `docker-compose up` runs Postgres partitions + Redis; test `WorktreeSandbox` against `benchmarks/fixtures/`! |
| **Phase 2: Deep Algorithms & PR Backend** *(Weeks 4–5)* | **1.5** Build `cfg-builder.ts` (basic blocks + early-return `401/403` dominance).<br>**1.6** Build `call-graph.ts` (cross-file imports + **Tarjan's SCC**).<br>**1.7** Build `taint-lattice.ts` + `summary-engine.ts` (4-state field-sensitive lattice, return-value taint, sanitizer cancellation, `UNKNOWN` escalation).<br>**1.8** Write unit tests on Express/Next.js fixtures proving multi-file SQLi/NoSQLi/Auth/SSRF detection. | **2.4** Build `llm-provider.ts` (`Ollama`, `Gemini`, `Disabled`) + `advisory-triage.ts` (Zod schema, 8s timeout, hard non-suppression guard).<br>**2.5** Build `patch-synthesizer.ts` + `verify-loop.ts` (`FAIL -> PATCH -> PASS`, max 2 retries, `TYPE_AND_RESCAN_VERIFIED` fallback) tested with mocked `Finding[]`.<br>**2.6** Build Fastify `webhooks.ts` (HMAC `timingSafeEqual`, `202`), BullMQ `pr-scan` / `sandbox-verify` / DLQ, and `outbox-relay.ts` (`SKIP LOCKED`) tested via `smee.io`. | **Integration Checkpoint 1:** Plug real `packages/core` into `packages/server` PR worker + `packages/verifier`! Open a real test PR on a forked repo and watch Check Run + comment update. |
| **Phase 3: Context Planner, CLI & LSP** *(Weeks 6–7)* | **1.9** Implement all 10 rule detectors + Shannon entropy secrets + CORS/Dockerfile + optional `sarif-importer.ts` (`npm audit`) + deterministic CVSS 3.1 (`cvss.ts`).<br>**1.10** Build `context-planner.ts` (`git diff --cached`, bounded BFS `maxFiles=40`, justification trace) + `ast-cache.ts` (SHA-256 atomic cache).<br>**1.11** Build `ast-normalizer.ts` + `decision-store.ts` (`.proofgate/decisions.json` + drift suspension) + `sarif.ts` / `markdown.ts`. | **2.7** Build GitHub OAuth + JWT + RBAC (`routes/auth.ts`, `repos.ts`, `scans.ts` keyset pagination, `decisions.ts`).<br>**2.8** Build `sse.ts` live progress streamer + `telemetry/` (Pino, OpenTelemetry, `/metrics`).<br>**2.9** Build `packages/lsp` (`vscode-languageserver`, 300ms debounce, single-flight cancellation, CodeAction Quick Fix) + `packages/vscode-ext` (squiggles, status bar, attack-path tree). | **Integration Checkpoint 2:** Open `benchmarks/fixtures/` in VS Code/Cursor → edit & save → see `<400ms` squiggle → click Quick Fix → see live `FAIL -> PATCH -> PASS` diff! |
| **Phase 4: CLI Polish & Next.js Web App** *(Weeks 8–9)* | **1.12** Build `packages/cli` (`init` with AI onboarding profiler, `scan --staged`, `scan --full`, `fix`, `hook install`, `pull-decisions`, `ui`, `--sarif`, `--pr-comment`).<br>**1.13** Create `.github/workflows/proofgate-action-template.yml` and test GitHub Action end-to-end.<br>**1.14** Build `tests/resilience/` chaos suite (broken syntax, cycles, no `tsconfig`, non-git, corrupt cache, hanging tests). | **2.10** Build `packages/web` Public Homepage (`/` with interactive pre-loaded Attack-Path explorer + benchmark cards + install guide).<br>**2.11** Build Tab 1 (`/dashboard` React Flow Attack-Path Graph + Context Budget trace + SSE live Sandbox runner).<br>**2.12** Build Tab 2 (`/dashboard/memory` drift review queue + sync) & Tab 3 (`/dashboard/trends` latency/block metrics + SARIF download). | **Integration Checkpoint 3:** End-to-end test: local CLI/LSP + `pull-decisions` + PR Bot + Next.js Dashboard all synced on one test repo! |

### Phase 5: Benchmarking, Stress Testing & Deployment (Weeks 10–12 — BOTH)
1. **Member 1:** Run `benchmarks/run-benchmarks.ts` across `nocodb@3ec82824`, `directus@ff53d3e6^`, `juice-shop`, `dvna`, `NodeGoat`, `nodejs-goof`, and 10+ OSS Express/Next.js repos; run `adversarial-llm-eval.ts` (comment prompt-injection comparison). Record honest Recall, FP reduction, and median/p95 latency.
2. **Member 2:** Run `benchmarks/k6-webhook-load.js` (`500` concurrent webhooks + SSE connections), capture Prometheus/OTel latency charts, redeem **one** Azure/DigitalOcean Student Pack VM (`2 vCPU / 4GB RAM`), deploy `packages/web` (Vercel) + Neon Postgres + Upstash Redis + Docker VM (`packages/server`).

### Phase 6: Publishing & Real User Acquisition (Weeks 13–14 — BOTH)
1. Publish `proofgate` CLI to **npm**, VS Code Extension to **VS Code Marketplace**, and reusable Action to **GitHub Marketplace**.
2. Record a crisp 45-second video: *`git add` catches unauthenticated SQLi across 3 files → `Propose & Verify Fix` runs `FAIL -> PATCH -> PASS` → PR Bot updates Check Run*.
3. Onboard 20–100 genuine users via IIIT Una teams, hackathon Discords, `r/nextjs`, `r/node`, `r/typescript`, and `Show HN`. Collect real feedback & ship v1.1 bugfixes!

---

## 7. Complete Limitations & Troubleshooting Playbook ("When Stuck, Check Here")

| Symptom / Failure Mode | Root Cause | Exact Fix / Fallback Built Into ProofGate |
| :--- | :--- | :--- |
| **`ts.createProgram` crashes or returns empty on plain `.js` repo** | Repo has no `tsconfig.json` or invalid config. | `ts-program.ts` auto-generates in-memory fallback options (`allowJs: true, checkJs: false`) and filters `node_modules`/`.next`. |
| **Scan freezes VS Code while typing** | Running full `ts.TypeChecker` on every keystroke. | Only analyze on `onDidSave` with `300ms` debounce + single-flight `AbortController` canceling previous in-flight runs; SHA-256 cache skips unchanged files. |
| **Missing Auth false negative on Express** | `app.use(requireAuth)` appears *below* the route in source code. | `express-recognizer.ts` tracks statement `orderIdx` per router instance and only applies `use()` guards to routes with `routeOrderIdx > guardOrderIdx`. |
| **Infinite loop / stack overflow on mutual recursion** | `fnA()` calls `fnB()` calls `fnA()`. | `call-graph.ts` condenses cycles via Tarjan's SCC and caps intra-SCC fixpoint iterations at `K = 10` (widening to `UNKNOWN`). |
| **`git worktree` fails on Windows (`EPERM` or missing `node_modules`)** | Windows symlinks need admin unless using `'junction'`; worktree checks out HEAD without staged changes. | Use `fs.symlinkSync(src, dst, 'junction')` on `win32`; pipe `git diff --cached` via `git apply` into the worktree; run startup orphan reaper. |
| **Sandbox exploit test fails with `ECONNREFUSED 5432`** | User repo expects live local Postgres/Mongo/Redis not present in `--network=none` sandbox. | Catch connection error / missing DB env, run `tsc --noEmit` + rescan (`0 findings`), and honestly report `TYPE_AND_RESCAN_VERIFIED` instead of `REJECTED` or fake `VERIFIED`. |
| **LLM API returns `429`, times out, or prints prose instead of JSON** | Network drop, rate limit, or weak model output. | Enforce `8s` `AbortController` + strict `zod` parser; on error, degrade silently to deterministic attack-path explanation & rule template remediation. |
| **Rapid PR pushes leave stale Check Run overwriting newer commit** | Async BullMQ worker for commit #1 finishes after commit #2. | `dedup.lua` stores `pr:active:{repoId}:{pr} = latestSha`; workers check `latestSha` before posting Outbox events and discard obsolete commits. |
| **`.proofgate/cache.json` corrupted after power loss** | Partial file write on crash. | Write to `.tmp` then `fs.renameSync` atomically; wrap `JSON.parse` in `try/catch` that deletes corrupt cache and triggers clean rebuild. |

---

## 8. Git Workflow & Quality Standards
- **Branching:** `main` is always deployable. Branches named `m1/feat-...` or `m2/fix-...`.
- **Reviews:** Every PR requires 1 teammate approval + passing GitHub Actions (`pnpm typecheck && pnpm test && pnpm test:resilience`).
- **Commit Hygiene:** Dogfood ProofGate pre-commit hook on `vul-project` itself starting Week 6!
