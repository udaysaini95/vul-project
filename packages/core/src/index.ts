import type { AttackPathStep, Finding, GateAction, ScanSummary } from "@proofgate/types";
import { createResilientProgram, sha256Normalized } from "./adapters/ts-program.js";
import { buildFunctionCFG, isTargetAuthenticated } from "./analysis/cfg-builder.js";
import { planAnalysisContext } from "./analysis/context-planner.js";
import { computeDeterministicCvss } from "./analysis/cvss.js";
import { scanHygieneAndAuthRules } from "./analysis/rules/hygiene-rules.js";
import { runBottomUpTaintAnalysis } from "./analysis/summary-engine.js";
import { ENGINE_CACHE_VERSION, loadAstCache, saveAstCache } from "./cache/ast-cache.js";
import { buildCallGraph } from "./indexers/call-graph.js";
import { extractExpressRoutes } from "./indexers/express-recognizer.js";
import { extractNextJsRoutes } from "./indexers/nextjs-recognizer.js";
import { computeStructuralAstHash } from "./memory/ast-normalizer.js";
import {
  loadDecisions,
  reconcileWithDecisionMemory,
  saveDecisions,
} from "./memory/decision-store.js";

export * from "./adapters/ts-program.js";
export * from "./indexers/express-recognizer.js";
export * from "./indexers/nextjs-recognizer.js";
export * from "./indexers/call-graph.js";
export * from "./analysis/cfg-builder.js";
export * from "./analysis/taint-lattice.js";
export * from "./analysis/summary-engine.js";
export * from "./analysis/context-planner.js";
export * from "./analysis/cvss.js";
export * from "./analysis/rules/hygiene-rules.js";
export * from "./cache/ast-cache.js";
export * from "./memory/ast-normalizer.js";
export * from "./memory/decision-store.js";
export * from "./reporters/sarif.js";
export * from "./reporters/markdown.js";
export interface AnalyzeOptions {
  repoRoot: string;
  mode: "full" | "staged" | "pr_diff";
  baseRef?: string;
  customAuthGuards?: string[];
  persistCache?: boolean;
}

/** Run the full ProofGate deterministic analysis pipeline on a repository. */
export async function analyzeRepo(options: AnalyzeOptions): Promise<ScanSummary> {
  const startedAt = performance.now();
  const ctx = createResilientProgram(options.repoRoot);
  const warnings = [...ctx.warnings];

  const { store: cacheStore, warnings: cacheWarnings } = loadAstCache(ctx.repoRoot);
  warnings.push(...cacheWarnings);

  const expressRes = extractExpressRoutes(ctx, options.customAuthGuards ?? []);
  const nextRes = extractNextJsRoutes(ctx, options.customAuthGuards ?? []);
  warnings.push(...expressRes.warnings, ...nextRes.warnings);

  const allRoutes = [...expressRes.routes, ...nextRes.routes];
  const callGraph = buildCallGraph(ctx);

  const plan = planAnalysisContext(ctx, callGraph, {
    mode: options.mode,
    baseRef: options.baseRef,
  });
  warnings.push(...plan.warnings);

  const taintRes = runBottomUpTaintAnalysis(ctx, callGraph);
  const hygieneHits = scanHygieneAndAuthRules(
    ctx.repoRoot,
    ctx.sourceFiles,
    allRoutes,
    callGraph,
  );

  // Map each function to any route that reaches it (for auth + AttackPath context)
  const routeByHandler = new Map(allRoutes.map((r) => [r.handlerId, r]));
  const rawFindings: Finding[] = [];

  for (const hit of taintRes.findings) {
    if (plan.effectiveMode !== "full" && !plan.selectedFiles.has(hit.filePath)) {
      continue;
    }

    const entryFn = callGraph.functions.get(hit.entryFnId);
    const matchingRoute = routeByHandler.get(hit.entryFnId);
    let isAuthenticated = matchingRoute ? matchingRoute.guards.length > 0 : false;

    if (!isAuthenticated && entryFn) {
      const cfg = buildFunctionCFG(entryFn.node, entryFn.sourceFile, isAuthenticated);
      isAuthenticated = isTargetAuthenticated(
        cfg,
        entryFn.node.getEnd() - 1,
        entryFn.sourceFile,
      );
    }

    const isUnknown = hit.taintState === "UNKNOWN";
    const cvss = computeDeterministicCvss(hit.category, isAuthenticated, isUnknown);

    const isChanged =
      plan.effectiveMode === "full" ||
      plan.changedFiles.has(hit.filePath) ||
      hit.callChain.some((step) => plan.changedFiles.has(step.filePath));

    const status: Finding["status"] = isUnknown
      ? "needs_human_review"
      : isChanged
        ? "newly_introduced"
        : "pre_existing_relevant";

    const gateAction: GateAction =
      status === "newly_introduced" &&
        (cvss.severity === "CRITICAL" || cvss.severity === "HIGH")
        ? "BLOCK"
        : "WARN";

    const sfEntry = ctx.sourceFiles.find((f) => f.filePath === hit.filePath);
    const astHash =
      entryFn && sfEntry
        ? computeStructuralAstHash(entryFn.node, entryFn.sourceFile)
        : sha256Normalized(`${hit.cwe}:${hit.filePath}:${hit.sinkCallee}`);

    const attackPath: AttackPathStep[] = [];
    if (matchingRoute) {
      attackPath.push({
        kind: "route",
        label: `${matchingRoute.method} ${matchingRoute.path} [${isAuthenticated ? "AUTH" : "NO AUTH"}]`,
        filePath: matchingRoute.location.filePath,
        line: matchingRoute.location.startLine,
      });
    }
    for (const step of hit.callChain) {
      attackPath.push({
        kind: step.label === hit.sinkCallee ? "sink" : "call",
        label: step.label,
        filePath: step.filePath,
        line: step.line,
      });
    }

    rawFindings.push({
      id: `PG-${rawFindings.length + 1}`,
      cwe: hit.cwe,
      title: `${hit.category.toUpperCase()} via ${hit.sourceLabel} reaching ${hit.sinkCallee}`,
      severity: cvss.severity,
      cvssScore: cvss.score,
      cvssVector: cvss.vector,
      status,
      filePath: hit.filePath,
      startLine: hit.line,
      endLine: hit.line,
      symbolName: entryFn?.name ?? hit.sinkCallee,
      astHash,
      attackPath,
      evidence: [
        `Source: ${hit.sourceLabel} -> Sink: ${hit.sinkCallee}`,
        `Auth status: ${isAuthenticated ? "Guarded" : "Unauthenticated"}`,
      ],
      contextTrace: plan.contextTrace,
      gateAction,
      remediationHint: `Sanitize or parameterize ${hit.sourceLabel} before passing to ${hit.sinkCallee}.`,
    });
  }

  for (const h of hygieneHits) {
    if (plan.effectiveMode !== "full" && !plan.selectedFiles.has(h.filePath)) {
      continue;
    }

    const cvss = computeDeterministicCvss(h.category, false, Boolean(h.needsHumanReview));
    const isChanged = plan.effectiveMode === "full" || plan.changedFiles.has(h.filePath);
    const status: Finding["status"] = h.needsHumanReview
      ? "needs_human_review"
      : isChanged
        ? "newly_introduced"
        : "pre_existing_relevant";
    const gateAction: GateAction =
      status === "newly_introduced" &&
        (cvss.severity === "CRITICAL" || cvss.severity === "HIGH")
        ? "BLOCK"
        : "WARN";

    const fn = callGraph.functions.get(h.symbolName);
    const astHash = fn
      ? computeStructuralAstHash(fn.node, fn.sourceFile)
      : sha256Normalized(`${h.cwe}:${h.filePath}:${h.symbolName}`);

    rawFindings.push({
      id: `PG-${rawFindings.length + 1}`,
      cwe: h.cwe,
      title: h.title,
      severity: cvss.severity,
      cvssScore: cvss.score,
      cvssVector: cvss.vector,
      status,
      filePath: h.filePath,
      startLine: h.line,
      endLine: h.line,
      symbolName: h.symbolName,
      astHash,
      attackPath: [
        {
          kind: h.category === "missing_auth" ? "route" : "sink",
          label: h.title,
          filePath: h.filePath,
          line: h.line,
        },
      ],
      evidence: h.evidence,
      contextTrace: plan.contextTrace,
      gateAction,
      remediationHint: h.remediationHint,
    });
  }

  // Reconcile against AST-hashed decision memory
  const { file: decisionFile, warnings: decWarnings } = loadDecisions(ctx.repoRoot);
  warnings.push(...decWarnings);
  const reconciled = reconcileWithDecisionMemory(rawFindings, decisionFile);

  if (reconciled.driftedDecisionIds.length > 0) {
    saveDecisions(ctx.repoRoot, decisionFile);
  }

  if (options.persistCache !== false) {
    for (const sf of ctx.sourceFiles) {
      cacheStore.files[sf.filePath] = {
        contentHash: sf.contentHash,
        routeCount: allRoutes.filter((r) => r.location.filePath === sf.filePath).length,
        functionCount: [...callGraph.functions.values()].filter(
          (f) => f.filePath === sf.filePath,
        ).length,
        updatedAt: new Date().toISOString(),
      };
    }
    cacheStore.engineVersion = ENGINE_CACHE_VERSION;
    try {
      saveAstCache(ctx.repoRoot, cacheStore);
    } catch {
      // Read-only filesystems skip cache write silently
    }
  }

  const finalGate: GateAction = reconciled.activeFindings.some((f) => f.gateAction === "BLOCK")
    ? "BLOCK"
    : reconciled.activeFindings.length > 0
      ? "WARN"
      : "PASS";

  return {
    schemaVersion: 1,
    repoRoot: ctx.repoRoot,
    mode: plan.effectiveMode,
    durationMs: Math.round(performance.now() - startedAt),
    filesIndexed: ctx.sourceFiles.length,
    contextFilesRead: plan.selectedFiles.size,
    gateAction: finalGate,
    findings: reconciled.activeFindings,
    warnings,
  };
}