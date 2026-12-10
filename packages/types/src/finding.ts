import { z } from "zod";

export const SeveritySchema = z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]);
export type Severity = z.infer<typeof SeveritySchema>;

export const FindingStatusSchema = z.enum([
  "newly_introduced",
  "pre_existing_relevant",
  "pre_existing_unrelated",
  "needs_human_review",
]);
export type FindingStatus = z.infer<typeof FindingStatusSchema>;

export const GateActionSchema = z.enum(["BLOCK", "WARN", "PASS"]);
export type GateAction = z.infer<typeof GateActionSchema>;

export const AttackPathStepSchema = z.object({
  kind: z.enum(["route", "guard", "call", "sanitizer", "sink"]),
  label: z.string(),
  filePath: z.string(),
  line: z.number().int().positive(),
});
export type AttackPathStep = z.infer<typeof AttackPathStepSchema>;

export const ContextItemSchema = z.object({
  filePath: z.string(),
  reason: z.string(),
  depth: z.number().int().nonnegative(),
});
export type ContextItem = z.infer<typeof ContextItemSchema>;

export const FindingSchema = z.object({
  id: z.string(),
  cwe: z.string(),
  title: z.string(),
  severity: SeveritySchema,
  cvssScore: z.number().min(0).max(10),
  cvssVector: z.string(),
  status: FindingStatusSchema,
  filePath: z.string(),
  startLine: z.number().int().positive(),
  endLine: z.number().int().positive(),
  symbolName: z.string(),
  astHash: z.string(),
  attackPath: z.array(AttackPathStepSchema),
  evidence: z.array(z.string()),
  contextTrace: z.array(ContextItemSchema),
  gateAction: GateActionSchema,
  remediationHint: z.string(),
});
export type Finding = z.infer<typeof FindingSchema>;

export const ScanSummarySchema = z.object({
  schemaVersion: z.literal(1),
  repoRoot: z.string(),
  mode: z.enum(["full", "staged", "pr_diff"]),
  durationMs: z.number().nonnegative(),
  filesIndexed: z.number().int().nonnegative(),
  contextFilesRead: z.number().int().nonnegative(),
  gateAction: GateActionSchema,
  findings: z.array(FindingSchema),
  warnings: z.array(z.string()),
});
export type ScanSummary = z.infer<typeof ScanSummarySchema>;
