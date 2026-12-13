import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
    analyzeRepo,
    createDecisionRecord,
    loadDecisions,
    saveDecisions,
} from "./index.js";

test("analyzeRepo catches cross-file SQLi in sample-vulnerable-api end-to-end", async () => {
    const fixtureRoot = path.resolve(
        process.cwd(),
        "../../benchmarks/fixtures/sample-vulnerable-api",
    );
    const summary = await analyzeRepo({
        repoRoot: fixtureRoot,
        mode: "full",
        persistCache: false,
    });

    assert.equal(summary.gateAction, "BLOCK");
    const sqli = summary.findings.find((f) => f.cwe === "CWE-89");
    assert.ok(sqli, "Expected CWE-89 SQL injection finding");
    assert.equal(sqli.severity, "CRITICAL");
    assert.equal(sqli.filePath, "src/db/reportQueries.ts");
});

test("AST decision memory preserves suppression on comments but suspends on code drift", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofgate-e2e-"));
    try {
        const file = path.join(tmpDir, "api.ts");
        const vulnCode = `
      declare const db: { query: (s: string) => void };
      export function runSearch(req: any) {
        const q = req.query.term;
        db.query(\`SELECT * FROM items WHERE name = '\${q}'\`);
      }
    `;
        fs.writeFileSync(file, vulnCode);

        const first = await analyzeRepo({ repoRoot: tmpDir, mode: "full" });
        const sqli = first.findings.find((f) => f.cwe === "CWE-89");
        assert.ok(sqli);

        // Record false positive decision
        const decision = createDecisionRecord(sqli, "mitigated_by_control", "Test allow", "dev1");
        saveDecisions(tmpDir, { schemaVersion: 1, decisions: [decision] });

        // Reformat + add comment -> astHash stays IDENTICAL -> still suppressed!
        fs.writeFileSync(
            file,
            `// Added explanatory comment\n\n${vulnCode}`,
        );
        const second = await analyzeRepo({ repoRoot: tmpDir, mode: "full" });
        assert.equal(second.findings.filter((f) => f.cwe === "CWE-89").length, 0);

        // Change actual code logic -> astHash DRIFTS -> automatically re-opens!
        fs.writeFileSync(
            file,
            `
      declare const db: { query: (s: string) => void };
      export function runSearch(req: any) {
        const q = req.body.newTerm;
        db.query(\`SELECT * FROM users WHERE name = '\${q}'\`);
      }
    `,
        );
        const third = await analyzeRepo({ repoRoot: tmpDir, mode: "full" });
        const reopened = third.findings.find((f) => f.cwe === "CWE-89");
        assert.ok(reopened);
        assert.equal(reopened.status, "needs_human_review");

        const updatedDecisions = loadDecisions(tmpDir);
        assert.equal(updatedDecisions.file.decisions[0]?.status, "suspended_drift");
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});