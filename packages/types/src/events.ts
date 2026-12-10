import { z } from "zod";

export const OutboxEventSchema = z.object({
  id: z.number().int().positive().optional(),
  aggregateId: z.string(),
  eventType: z.enum([
    "github.check_run.upsert",
    "github.pr_comment.upsert",
    "github.sarif.upload",
  ]),
  payload: z.record(z.unknown()),
  status: z.enum(["pending", "processing", "completed", "dead_letter"]),
  attempts: z.number().int().nonnegative(),
});
export type OutboxEvent = z.infer<typeof OutboxEventSchema>;

export const SSEProgressEventSchema = z.object({
  scanId: z.string(),
  stage: z.enum([
    "queued",
    "indexing",
    "analyzing",
    "verifying",
    "completed",
    "failed",
  ]),
  message: z.string(),
  timestamp: z.string().datetime(),
});
export type SSEProgressEvent = z.infer<typeof SSEProgressEventSchema>;
