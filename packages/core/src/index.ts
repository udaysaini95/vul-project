import type { ScanSummary } from "@proofgate/types";

export interface AnalyzeOptions {
  repoRoot: string;
  mode: "full" | "staged" | "pr_diff";
}

/** Placeholder entrypoint for Member 1: 2-pass ts.TypeChecker + CFG + Tarjan SCC engine. */
export async function analyzeRepo(options: AnalyzeOptions): Promise<ScanSummary> {
  return {
    schemaVersion: 1,
    repoRoot: options.repoRoot,
    mode: options.mode,
    durationMs: 0,
    filesIndexed: 0,
    contextFilesRead: 0,
    gateAction: "PASS",
    findings: [],
    warnings: ["Core engine scaffolded — implementation starts in Phase 1."],
  };
}
