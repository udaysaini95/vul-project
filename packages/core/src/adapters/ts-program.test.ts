import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createResilientProgram, toPosixRelative } from "./ts-program.js";

test("loads sample-vulnerable-api using fallback config and resolves cross-file types", () => {
    const fixtureRoot = path.resolve(
        process.cwd(),
        "../../benchmarks/fixtures/sample-vulnerable-api",
    );
    const ctx = createResilientProgram(fixtureRoot);

    assert.equal(ctx.usedFallbackConfig, true);
    assert.equal(ctx.sourceFiles.length, 3);

    const paths = ctx.sourceFiles.map((f) => f.filePath);
    assert.deepEqual(paths, [
        "src/app.ts",
        "src/db/reportQueries.ts",
        "src/routes/reports.ts",
    ]);
    assert.ok(ctx.checker);
});

test("recovers partial AST when a file contains broken syntax", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofgate-syntax-"));
    try {
        fs.writeFileSync(
            path.join(tmpDir, "broken.ts"),
            "export function broken( { const x = 1; }\nexport function valid() { return 42; }\n",
        );

        const ctx = createResilientProgram(tmpDir);
        assert.equal(ctx.sourceFiles.length, 1);
        assert.ok(ctx.sourceFiles[0]!.syntaxErrors.length > 0);
        assert.ok(
            ctx.warnings.some((w) => w.includes("Partial AST mode")),
            "Expected partial AST warning",
        );
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test("toPosixRelative always normalizes separators to forward slashes", () => {
    const rel = toPosixRelative("/repo/root", "/repo/root/src/routes/reports.ts");
    assert.equal(rel, "src/routes/reports.ts");
});