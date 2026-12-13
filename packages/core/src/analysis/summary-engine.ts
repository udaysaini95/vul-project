import ts from "typescript";
import type { SinkNode, TaintState } from "@proofgate/types";
import { toPosixRelative, type ResilientProgramContext } from "../adapters/ts-program.js";
import type { IndexedFunction, RepoCallGraph } from "../indexers/call-graph.js";
import {
    evaluateExprTaint,
    joinTaintValue,
    matchSinkRule,
    type TaintEnv,
    type TaintValue,
} from "./taint-lattice.js";

export interface SummarySinkHit {
    cwe: string;
    category: SinkNode["category"];
    callee: string;
    filePath: string;
    line: number;
    taintState: TaintState;
    sourceLabel?: string;
    /** Non-empty when taint originated from parameter(s) of this function. */
    viaParamIndices: number[];
    /** Nested call steps from this function down to the sink. */
    callSteps: Array<{ fnId: string; filePath: string; line: number; label: string }>;
}

export interface FunctionSummary {
    fnId: string;
    sinkHits: SummarySinkHit[];
    /** Parameter indices whose taint flows out via `return ...`. */
    paramToReturn: Set<number>;
    returnsDirectTaint: TaintValue | null;
}

export interface TaintReportHit {
    cwe: string;
    category: SinkNode["category"];
    entryFnId: string;
    sinkCallee: string;
    filePath: string;
    line: number;
    taintState: TaintState;
    sourceLabel: string;
    callChain: Array<{ fnId: string; filePath: string; line: number; label: string }>;
}

function summarizeFunction(
    fn: IndexedFunction,
    summaries: Map<string, FunctionSummary>,
    callGraph: RepoCallGraph,
    ctx: ResilientProgramContext,
): FunctionSummary {
    const sf = fn.sourceFile;
    const env: TaintEnv = new Map();
    const allowListVars = new Set<string>();

    // Seed each parameter with its symbolic index
    fn.params.forEach((paramName, idx) => {
        env.set(paramName, {
            state: "UNTAINTED",
            paramIndices: new Set([idx]),
        });
    });

    const sinkHits: SummarySinkHit[] = [];
    const paramToReturn = new Set<number>();
    let returnsDirectTaint: TaintValue | null = null;

    const callSitesByNode = new Map<ts.CallExpression, string>();
    for (const cs of callGraph.callSites) {
        if (cs.callerId === fn.id) {
            callSitesByNode.set(cs.callNode, cs.calleeId);
        }
    }

    function processNode(node: ts.Node): void {
        // Track variable assignments: `const x = ...` or `const { a, b } = req.query`
        if (ts.isVariableDeclaration(node) && node.initializer) {
            const rhsTaint = evaluateExprTaint(node.initializer, env, sf, allowListVars);

            // Handle call return-value taint propagation: `const x = helper(req.query.id)`
            let effectiveTaint = rhsTaint;
            if (ts.isCallExpression(node.initializer)) {
                const calleeId = callSitesByNode.get(node.initializer);
                const calleeSummary = calleeId ? summaries.get(calleeId) : undefined;
                if (calleeSummary) {
                    for (const retParamIdx of calleeSummary.paramToReturn) {
                        const arg = node.initializer.arguments[retParamIdx];
                        if (arg) {
                            effectiveTaint = joinTaintValue(
                                effectiveTaint,
                                evaluateExprTaint(arg, env, sf, allowListVars),
                            );
                        }
                    }
                    if (calleeSummary.returnsDirectTaint) {
                        effectiveTaint = joinTaintValue(effectiveTaint, calleeSummary.returnsDirectTaint);
                    }
                }
            }

            if (ts.isIdentifier(node.name)) {
                const varName = node.name.text;
                if (varName.toUpperCase().includes("ALLOWED")) {
                    allowListVars.add(varName);
                }
                env.set(varName, effectiveTaint);
            } else if (ts.isObjectBindingPattern(node.name)) {
                for (const el of node.name.elements) {
                    const propName = el.propertyName?.getText(sf) ?? el.name.getText(sf);
                    const localName = el.name.getText(sf);
                    env.set(localName, {
                        state: effectiveTaint.state,
                        paramIndices: new Set(effectiveTaint.paramIndices),
                        sourceLabel: effectiveTaint.sourceLabel
                            ? `${effectiveTaint.sourceLabel}.${propName}`
                            : undefined,
                    });
                }
            }
        }

        // Track reassignments: `x = req.query.foo`
        if (
            ts.isBinaryExpression(node) &&
            node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
            ts.isIdentifier(node.left)
        ) {
            const rhsTaint = evaluateExprTaint(node.right, env, sf, allowListVars);
            const prev = env.get(node.left.text);
            env.set(node.left.text, prev ? joinTaintValue(prev, rhsTaint) : rhsTaint);
        }

        // Check sink calls & inter-procedural callee summaries
        if (ts.isCallExpression(node)) {
            const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
            const sinkMatch = matchSinkRule(node, sf);

            if (sinkMatch) {
                for (const argIdx of sinkMatch.vulnerableArgIndices) {
                    const arg = node.arguments[argIdx];
                    if (!arg) continue;
                    const taint = evaluateExprTaint(arg, env, sf, allowListVars);
                    if (
                        taint.state === "TAINTED" ||
                        taint.state === "UNKNOWN" ||
                        taint.paramIndices.size > 0
                    ) {
                        sinkHits.push({
                            cwe: sinkMatch.cwe,
                            category: sinkMatch.category,
                            callee: sinkMatch.callee,
                            filePath: fn.filePath,
                            line,
                            taintState: taint.state,
                            sourceLabel: taint.sourceLabel,
                            viaParamIndices: [...taint.paramIndices],
                            callSteps: [{ fnId: fn.id, filePath: fn.filePath, line, label: sinkMatch.callee }],
                        });
                    }
                }
            }

            // Propagate taint into called repo functions using their bottom-up summary
            const calleeId = callSitesByNode.get(node);
            const calleeSummary = calleeId ? summaries.get(calleeId) : undefined;
            if (calleeSummary) {
                for (const subHit of calleeSummary.sinkHits) {
                    if (subHit.viaParamIndices.length === 0) continue;

                    for (const paramIdx of subHit.viaParamIndices) {
                        const passedArg = node.arguments[paramIdx];
                        if (!passedArg) continue;
                        const argTaint = evaluateExprTaint(passedArg, env, sf, allowListVars);
                        if (
                            argTaint.state === "TAINTED" ||
                            argTaint.state === "UNKNOWN" ||
                            argTaint.paramIndices.size > 0
                        ) {
                            sinkHits.push({
                                ...subHit,
                                taintState: argTaint.state,
                                sourceLabel: argTaint.sourceLabel ?? subHit.sourceLabel,
                                viaParamIndices: [...argTaint.paramIndices],
                                callSteps: [
                                    {
                                        fnId: fn.id,
                                        filePath: fn.filePath,
                                        line,
                                        label: `${fn.name} -> ${callGraph.functions.get(calleeId!)?.name ?? calleeId}`,
                                    },
                                    ...subHit.callSteps,
                                ],
                            });
                        }
                    }
                }
            }
        }

        // Track `return ...` for return-value taint propagation
        if (ts.isReturnStatement(node) && node.expression) {
            const retTaint = evaluateExprTaint(node.expression, env, sf, allowListVars);
            for (const pIdx of retTaint.paramIndices) {
                paramToReturn.add(pIdx);
            }
            if (retTaint.state === "TAINTED" || retTaint.state === "UNKNOWN") {
                returnsDirectTaint = returnsDirectTaint
                    ? joinTaintValue(returnsDirectTaint, retTaint)
                    : retTaint;
            }
        }

        // Do not cross into nested function declarations (they have their own summary)
        if (
            node !== fn.node &&
            (ts.isFunctionDeclaration(node) ||
                ts.isFunctionExpression(node) ||
                ts.isArrowFunction(node) ||
                ts.isMethodDeclaration(node))
        ) {
            return;
        }

        ts.forEachChild(node, processNode);
    }

    if (fn.node.body) {
        ts.forEachChild(fn.node.body, processNode);
    }

    // Suppress unused variable warning for ctx/toPosixRelative while keeping uniform signature
    void toPosixRelative(ctx.repoRoot, fn.filePath);

    return { fnId: fn.id, sinkHits, paramToReturn, returnsDirectTaint };
}

/**
 * Run bottom-up inter-procedural taint analysis across Tarjan SCCs.
 * Returns only concrete findings where a TAINTED or UNKNOWN source reaches a sink.
 */
export function runBottomUpTaintAnalysis(
    ctx: ResilientProgramContext,
    callGraph: RepoCallGraph,
): { summaries: Map<string, FunctionSummary>; findings: TaintReportHit[] } {
    const summaries = new Map<string, FunctionSummary>();
    const MAX_SCC_ITER = 10;

    for (const scc of callGraph.sccsBottomUp) {
        const iterations = scc.length > 1 ? MAX_SCC_ITER : 1;
        for (let iter = 0; iter < iterations; iter++) {
            let changed = false;
            for (const fnId of scc) {
                const fn = callGraph.functions.get(fnId);
                if (!fn) continue;
                const nextSummary = summarizeFunction(fn, summaries, callGraph, ctx);
                const prev = summaries.get(fnId);
                if (
                    !prev ||
                    prev.sinkHits.length !== nextSummary.sinkHits.length ||
                    prev.paramToReturn.size !== nextSummary.paramToReturn.size
                ) {
                    summaries.set(fnId, nextSummary);
                    changed = true;
                }
            }
            if (!changed) break;
        }
    }

    // Collect findings that are concretely tainted by HTTP sources (not merely uncalled parameters)
    const findings: TaintReportHit[] = [];
    const dedup = new Set<string>();

    for (const [fnId, summary] of summaries.entries()) {
        for (const hit of summary.sinkHits) {
            if (hit.taintState !== "TAINTED" && hit.taintState !== "UNKNOWN") continue;
            const key = `${hit.cwe}:${hit.filePath}:${hit.line}:${hit.callee}:${hit.sourceLabel ?? ""}`; if (dedup.has(key)) continue;
            dedup.add(key);

            findings.push({
                cwe: hit.cwe,
                category: hit.category,
                entryFnId: fnId,
                sinkCallee: hit.callee,
                filePath: hit.filePath,
                line: hit.line,
                taintState: hit.taintState,
                sourceLabel: hit.sourceLabel ?? "dynamic_unknown",
                callChain: hit.callSteps,
            });
        }
    }

    return { summaries, findings };
}