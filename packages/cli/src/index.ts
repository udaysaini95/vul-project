#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { analyzeRepo, toPrCommentMarkdown, toSarifReport } from "@proofgate/core";

function printHelp(): void {
  console.log(`ProofGate CLI v0.1.0

Usage:
  proofgate scan [--staged | --full | --pr-diff] [--base origin/main] [--path .] [--sarif out.sarif] [--markdown] [--json]
  proofgate hook install [--path .]
`);
}

function installPreCommitHook(repoRoot: string): number {
  const gitHooksDir = path.join(repoRoot, ".git", "hooks");
  if (!fs.existsSync(gitHooksDir)) {
    console.error("Error: No .git/hooks directory found. Run git init first.");
    return 1;
  }

  const hookPath = path.join(gitHooksDir, "pre-commit");
  const script = `#!/bin/sh
echo "[ProofGate] Scanning staged changes..."
npx proofgate scan --staged
`;
  fs.writeFileSync(hookPath, script, { mode: 0o755 });
  console.log(`Installed ProofGate pre-commit hook at ${hookPath}`);
  return 0;
}


export async function main(argv = process.argv.slice(2)): Promise<number> {
  const command = argv[0];
  if (!command || command === "--help" || command === "-h") {
    printHelp();
    return 0;
  }

  const rest = argv.slice(1);
  const { values } = parseArgs({
    args: rest,
    allowPositionals: true,
    options: {
      staged: { type: "boolean", default: false },
      full: { type: "boolean", default: false },
      "pr-diff": { type: "boolean", default: false },
      base: { type: "string", default: "origin/main" },
      path: { type: "string", default: process.cwd() },
      sarif: { type: "string" },
      markdown: { type: "boolean", default: false },
      json: { type: "boolean", default: false },
    },
  });

  const repoRoot = path.resolve(values.path);

  if (command === "hook") {
    const sub = rest[0];
    if (sub === "install") return installPreCommitHook(repoRoot);
    printHelp();
    return 1;
  }

  if (command !== "scan") {
    console.error(`Unknown command: ${command}`);
    printHelp();
    return 1;
  }

  const mode = values.staged
    ? "staged"
    : values["pr-diff"]
      ? "pr_diff"
      : "full";

  const summary = await analyzeRepo({
    repoRoot,
    mode,
    baseRef: values.base,
  });

  if (values.sarif) {
    const outPath = path.resolve(values.sarif);
    fs.writeFileSync(outPath, JSON.stringify(toSarifReport(summary), null, 2), "utf8");
    console.log(`SARIF 2.1.0 report written to ${outPath}`);
  }

  if (values.json) {
    console.log(JSON.stringify(summary, null, 2));
  } else if (values.markdown) {
    console.log(toPrCommentMarkdown(summary));
  } else {
    console.log(
      `\n[ProofGate] Gate: ${summary.gateAction} | Mode: ${summary.mode} | Files: ${summary.contextFilesRead}/${summary.filesIndexed} | Time: ${summary.durationMs}ms`,
    );
    for (const f of summary.findings) {
      console.log(`\n  [${f.severity} CVSS ${f.cvssScore}] ${f.cwe} (${f.gateAction}) - ${f.title}`);
      console.log(`    Location: ${f.filePath}:${f.startLine}`);
      console.log(`    Path:     ${f.attackPath.map((s) => s.label).join(" -> ")}`);
      console.log(`    Fix Hint: ${f.remediationHint}`);
    }
    if (summary.findings.length === 0) {
      console.log("  No findings detected.");
    }
    for (const w of summary.warnings) {
      console.log(`  [warn] ${w}`);
    }
  }

  return summary.gateAction === "BLOCK" ? 1 : 0;
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}` || process.argv[1]?.endsWith("index.js")) {
  main().then((code) => process.exit(code));
}