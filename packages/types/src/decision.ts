import { z } from "zod";

export const DecisionTypeSchema = z.enum([
  "false_positive",
  "mitigated_by_control",
  "accepted_risk",
  "fixed_verified",
]);
export type DecisionType = z.infer<typeof DecisionTypeSchema>;

export const DecisionStatusSchema = z.enum([
  "active",
  "suspended_drift",
  "expired",
  "revoked",
]);
export type DecisionStatus = z.infer<typeof DecisionStatusSchema>;

export const DecisionRecordSchema = z.object({
  id: z.string(),
  ruleCwe: z.string(),
  filePath: z.string(),
  symbolName: z.string(),
  astHash: z.string(),
  decisionType: DecisionTypeSchema,
  rationale: z.string().min(3),
  decidedBy: z.string(),
  status: DecisionStatusSchema,
  createdAt: z.string().datetime(),
  expiresAt: z.string().datetime().nullable(),
});
export type DecisionRecord = z.infer<typeof DecisionRecordSchema>;

export const DecisionFileSchema = z.object({
  schemaVersion: z.literal(1),
  decisions: z.array(DecisionRecordSchema),
});
export type DecisionFile = z.infer<typeof DecisionFileSchema>;
