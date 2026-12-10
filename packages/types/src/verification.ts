import { z } from "zod";
import type { Finding } from "./finding.js";

export const VerificationStatusSchema = z.enum([
  "VERIFIED",
  "TYPE_AND_RESCAN_VERIFIED",
  "REJECTED",
]);
export type VerificationStatus = z.infer<typeof VerificationStatusSchema>;

export const VerificationResultSchema = z.object({
  findingId: z.string(),
  status: VerificationStatusSchema,
  exploitFailedBefore: z.boolean(),
  existingTestsPassed: z.boolean().nullable(),
  exploitPassedAfter: z.boolean().nullable(),
  rescanClean: z.boolean(),
  exploitTestDiff: z.string(),
  patchDiff: z.string(),
  targetFileSha256: z.string(),
  logs: z.string(),
  attempts: z.number().int().positive(),
});
export type VerificationResult = z.infer<typeof VerificationResultSchema>;

/** Advisory AI schema: physically excludes severity downgrade or gate bypass fields. */
export const AdvisoryResultSchema = z.object({
  explanation: z.string(),
  escalateToHuman: z.boolean(),
  confidenceNote: z.string(),
});
export type AdvisoryResult = z.infer<typeof AdvisoryResultSchema>;

export const FixProposalSchema = z.object({
  patchDiff: z.string(),
  exploitTestCode: z.string(),
  exploitTestFilePath: z.string(),
  rationale: z.string(),
});
export type FixProposal = z.infer<typeof FixProposalSchema>;

export const RepoConfigSuggestionSchema = z.object({
  authGuards: z.array(z.string()),
  sanitizers: z.array(z.string()),
  publicRoutes: z.array(z.string()),
});
export type RepoConfigSuggestion = z.infer<typeof RepoConfigSuggestionSchema>;

export interface SandboxExecutionInput {
  repoRoot: string;
  patchDiff?: string;
  testFiles: Array<{ relativePath: string; content: string }>;
  timeoutMs: number;
}

export interface SandboxExecutionOutput {
  exitCode: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
}

export interface SandboxRunner {
  readonly mode: "worktree" | "docker";
  runTests(input: SandboxExecutionInput): Promise<SandboxExecutionOutput>;
}

export interface LLMProvider {
  readonly providerName: string;
  explainFinding(finding: Finding, codeSlice: string): Promise<AdvisoryResult>;
  synthesizeFix(
    finding: Finding,
    codeSlice: string,
    previousError?: string,
  ): Promise<FixProposal>;
  profileRepo(signatures: string[]): Promise<RepoConfigSuggestion>;
}
