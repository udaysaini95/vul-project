import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createResilientProgram } from "../adapters/ts-program.js";
import { buildCallGraph } from "../indexers/call-graph.js";
import {
    computeCacheDelta,
    loadAstCache,
    saveAstCache,
} from "../cache/ast-cache.js";
import { parseUnifiedDiff, planAnalysisContext } from "./context-planner.js";

test("parseUnifiedDiff extracts added/modified line numbers accurately", () => {
    const sampleDiff = [
        "diff --git a/src/db/reportQueries.ts b/src/db/reportQueries.ts",
        "--- a/src/db/reportQueries.ts",
        "+++ b/src/db/reportQueries.ts",
        "@@ -6,1 +6,2 @@ export async function getOrdersReport() {",
        "+  return rawQuery(`SELECT * FROM orders ORDER BY ${sortCol}`);",
        "+  // second line",
    ].join("\n");

    const map = parseUnifiedDiff(sampleDiff);
    assert.deepEqual([...(map.get("src/db/reportQueries.ts") ?? [])], [6, 7]);
});

test("staged git diff triggers bounded bidirectional BFS pulling caller routes + callee sinks", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofgate-bfs-"));
    try {
        execFileSync("git", ["init"], { cwd: tmpDir, stdio: "ignore" });
        execFileSync("git", ["config", "user.email", "test@proofgate.dev"], { cwd: tmpDir });
        execFileSync("git", ["config", "user.name", "ProofGate"], { cwd: tmpDir });

        fs.mkdirSync(path.join(tmpDir, "src"), { recursive: true });
        fs.writeFileSync(
            path.join(tmpDir, "src", "sink.ts"),
            `export function runSql(q: string) { return q; }\n`,
        );
        fs.writeFileSync(
            path.join(tmpDir, "src", "service.ts"),
            `import { runSql } from "./sink.js";\nexport function fetchOrder(id: string) { return runSql("safe"); }\n`,
        );
        fs.writeFileSync(
            path.join(tmpDir, "src", "route.ts"),
            `import { fetchOrder } from "./service.js";\nexport function getOrder(req: any) { return fetchOrder(req.query.id); }\n`,
        );
        fs.writeFileSync(
            path.join(tmpDir, "src", "unrelated.ts"),
            `export function hello() { return "world"; }\n`,
        );

        execFileSync("git", ["add", "."], { cwd: tmpDir, stdio: "ignore" });
        execFileSync("git", ["commit", "-m", "init"], { cwd: tmpDir, stdio: "ignore" });

        // Edit ONLY src/service.ts and stage it!
        fs.writeFileSync(
            path.join(tmpDir, "src", "service.ts"),
            `import { runSql } from "./sink.js";\nexport function fetchOrder(id: string) { return runSql(\`SELECT * FROM orders WHERE id=\${id}\`); }\n`,
        );
        execFileSync("git", ["add", "src/service.ts"], { cwd: tmpDir, stdio: "ignore" });

        const ctx = createResilientProgram(tmpDir);
        const graph = buildCallGraph(ctx);
        const plan = planAnalysisContext(ctx, graph, { mode: "staged", maxFiles: 10 });

        assert.equal(plan.effectiveMode, "staged");
        assert.ok(plan.selectedFiles.has("src/service.ts"));
        assert.ok(plan.selectedFiles.has("src/route.ts"), "Must walk UP to caller route.ts");
        assert.ok(plan.selectedFiles.has("src/sink.ts"), "Must walk DOWN to callee sink.ts");
        assert.equal(plan.selectedFiles.has("src/unrelated.ts"), false, "Must NOT read unrelated files");
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test("non-git folder falls back cleanly and ast-cache recovers from corrupted JSON", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofgate-cache-"));
    try {
        fs.writeFileSync(path.join(tmpDir, "index.ts"), "export const x = 1;\n");
        const ctx = createResilientProgram(tmpDir);
        const graph = buildCallGraph(ctx);

        const plan = planAnalysisContext(ctx, graph, { mode: "staged" });
        assert.equal(plan.effectiveMode, "full");
        assert.ok(plan.warnings.some((w) => w.includes("No .git")));

        // Test atomic save & delta check
        saveAstCache(tmpDir, {
            engineVersion: "0.1.0",
            files: {
                "index.ts": {
                    contentHash: ctx.sourceFiles[0]!.contentHash,
                    routeCount: 0,
                    functionCount: 0,
                    updatedAt: new Date().toISOString(),
                },
            },
        });
        const loaded = loadAstCache(tmpDir);
        const delta = computeCacheDelta(ctx.sourceFiles, loaded.store);
        assert.deepEqual(delta.unchangedFiles, ["index.ts"]);

        // Corrupt cache.json intentionally and verify auto-recovery
        fs.writeFileSync(path.join(tmpDir, ".proofgate", "cache.json"), "{ BROKEN JSON !!!");
        const recovered = loadAstCache(tmpDir);
        assert.deepEqual(recovered.store.files, {});
        assert.ok(recovered.warnings.some((w) => w.includes("Corrupted")));
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});