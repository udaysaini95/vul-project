import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createResilientProgram } from "../adapters/ts-program.js";
import { buildCallGraph } from "../indexers/call-graph.js";
import { runBottomUpTaintAnalysis } from "./summary-engine.js";

test("detects cross-file SQLi in sample-vulnerable-api while ignoring parameterized $1 arg", () => {
    const fixtureRoot = path.resolve(
        process.cwd(),
        "../../benchmarks/fixtures/sample-vulnerable-api",
    );
    const ctx = createResilientProgram(fixtureRoot);
    const graph = buildCallGraph(ctx);
    const { findings } = runBottomUpTaintAnalysis(ctx, graph);

    assert.equal(findings.length, 1);
    assert.equal(findings[0]!.cwe, "CWE-89");
    assert.equal(findings[0]!.filePath, "src/db/reportQueries.ts");
    assert.ok(findings[0]!.sourceLabel.includes("req.query.sortBy"));
    assert.equal(findings[0]!.callChain.length, 2);
});

test("clears taint on sanitizer and propagates return-value taint across wrappers", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofgate-taint-"));
    try {
        fs.writeFileSync(
            path.join(tmpDir, "helpers.ts"),
            `export function extractUrl(req: any) { return req.body.avatarUrl; }`,
        );
        fs.writeFileSync(
            path.join(tmpDir, "routes.ts"),
            `import { extractUrl } from "./helpers.js";
       declare function fetch(u: string): Promise<any>;
       declare const db: { query: (sql: string) => void };

       export async function unsafeAvatar(req: any) {
         const target = extractUrl(req);
         await fetch(target);
       }

       export function safeNumericQuery(req: any) {
         const cleanId = Number(req.params.id);
         db.query(\`SELECT * FROM users WHERE id = \${cleanId}\`);
       }`,
        );

        const ctx = createResilientProgram(tmpDir);
        const graph = buildCallGraph(ctx);
        const { findings } = runBottomUpTaintAnalysis(ctx, graph);

        assert.equal(findings.length, 1);
        assert.equal(findings[0]!.cwe, "CWE-918");
        assert.equal(findings[0]!.sinkCallee, "fetch");
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});