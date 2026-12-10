import { z } from "zod";

export const TaintStateSchema = z.enum([
  "UNTAINTED",
  "SANITIZED",
  "UNKNOWN",
  "TAINTED",
]);
export type TaintState = z.infer<typeof TaintStateSchema>;

export const TAINT_RANK: Record<TaintState, number> = {
  UNTAINTED: 0,
  SANITIZED: 1,
  UNKNOWN: 2,
  TAINTED: 3,
};

/** Lattice least-upper-bound join at CFG branch merges. */
export function joinTaint(a: TaintState, b: TaintState): TaintState {
  return TAINT_RANK[a] >= TAINT_RANK[b] ? a : b;
}

export interface SourceLocation {
  filePath: string;
  startLine: number;
  endLine: number;
}

export interface GuardNode {
  name: string;
  kind: "middleware" | "early_return" | "session_check";
  orderIndex: number;
  location: SourceLocation;
}

export interface RouteNode {
  id: string;
  framework: "express" | "nextjs_app_router" | "nextjs_server_action";
  method: string;
  path: string;
  handlerId: string;
  guards: GuardNode[];
  orderIndex: number;
  location: SourceLocation;
}

export interface SinkNode {
  id: string;
  cwe: string;
  category:
    | "sqli"
    | "nosqli"
    | "ssrf"
    | "cmd_exec"
    | "path_traversal"
    | "open_redirect"
    | "idor_hint"
    | "xss";
  callee: string;
  taintedArgIndices: number[];
  location: SourceLocation;
}

export interface CallEdge {
  callerId: string;
  calleeId: string;
  argTaintMap: Record<number, TaintState>;
  location: SourceLocation;
}

export interface FunctionNode {
  id: string;
  name: string;
  exported: boolean;
  params: string[];
  sinks: SinkNode[];
  calls: CallEdge[];
  guards: GuardNode[];
  astHash: string;
  location: SourceLocation;
}

export interface ImportEdge {
  fromFile: string;
  toFile: string;
  importedNames: string[];
}

export interface SecretHit {
  ruleId: string;
  entropy: number;
  location: SourceLocation;
}

export interface ConfigIssue {
  ruleId: string;
  cwe: string;
  message: string;
  location: SourceLocation;
}

export interface FileIR {
  schemaVersion: 1;
  filePath: string;
  contentHash: string;
  routes: RouteNode[];
  functions: FunctionNode[];
  imports: ImportEdge[];
  secrets: SecretHit[];
  configIssues: ConfigIssue[];
  parseWarnings: string[];
}

export interface LanguageAdapter {
  readonly languageId: string;
  readonly extensions: readonly string[];
  extractFileIR(filePath: string, content: string): Promise<FileIR>;
}

export interface FrameworkRecognizer {
  readonly frameworkId: string;
  extractRoutesAndGuards(filePath: string, content: string): Promise<{
    routes: RouteNode[];
    guards: GuardNode[];
  }>;
}
