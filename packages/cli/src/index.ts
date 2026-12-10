import { analyzeRepo } from "@proofgate/core";

export async function runCli(repoRoot: string) {
  return analyzeRepo({ repoRoot, mode: "full" });
}
