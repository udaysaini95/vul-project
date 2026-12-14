import fs from "node:fs";
import path from "node:path";
import { analyzeRepo } from "../packages/core/dist/index.js";

const TARGETS = [
    { name: "sample-vulnerable-api", relPath: "benchmarks/fixtures/sample-vulnerable-api" },
    { name: "appsecco/dvna", relPath: "benchmarks/corpus/dvna" },
    { name: "OWASP/NodeGoat", relPath: "benchmarks/corpus/NodeGoat" },
    { name: "juice-shop/juice-shop", relPath: "benchmarks/corpus/juice-shop" },
];

const results = [];

for (const target of TARGETS) {
    const fullPath = path.resolve(process.cwd(), target.relPath);
    if (!fs.existsSync(fullPath)) {
        console.log(`[skip] ${target.name} not found at ${target.relPath}`);
        continue;
    }

    const summary = await analyzeRepo({
        repoRoot: fullPath,
        mode: "full",
        persistCache: false,
    });

    const cweCounts = {};
    for (const f of summary.findings) {
        cweCounts[f.cwe] = (cweCounts[f.cwe] ?? 0) + 1;
    }

    results.push({
        repo: target.name,
        filesIndexed: summary.filesIndexed,
        durationMs: summary.durationMs,
        gate: summary.gateAction,
        totalFindings: summary.findings.length,
        cwes: cweCounts,
    });
}

console.log("\n=== ProofGate Benchmark Results ===");
console.table(
    results.map((r) => ({
        Repo: r.repo,
        Files: r.filesIndexed,
        "Time (ms)": r.durationMs,
        Gate: r.gate,
        Findings: r.totalFindings,
        CWEs: JSON.stringify(r.cwes),
    })),
);