import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { ContextItem } from "@proofgate/types";
import type { ResilientProgramContext } from "../adapters/ts-program.js";
import type { RepoCallGraph } from "../indexers/call-graph.js";

export interface ContextPlanResult {
    effectiveMode: "full" | "staged" | "pr_diff";
    changedFiles: Set<string>;
    changedLinesByFile: Map<string, Set<number>>;
    selectedFiles: Set<string>;
    selectedFnIds: Set<string>;
    contextTrace: ContextItem[];
    warnings: string[];
}

/** Parse `git diff --unified=0` output into a map of file -> changed 1-based line numbers. */
export function parseUnifiedDiff(diffText: string): Map<string, Set<number>> {
    const result = new Map<string, Set<number>>();
    let currentFile: string | null = null;

    for (const rawLine of diffText.split(/\r?\n/)) {
        if (rawLine.startsWith("+++ b/")) {
            currentFile = rawLine.slice("+++ b/".length).trim();
            if (!result.has(currentFile)) {
                result.set(currentFile, new Set());
            }
            continue;
        }
        if (rawLine.startsWith("+++ /dev/null")) {
            currentFile = null;
            continue;
        }

        const hunkMatch = rawLine.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/);
        if (hunkMatch && currentFile) {
            const start = Number(hunkMatch[1]);
            const count = hunkMatch[2] !== undefined ? Number(hunkMatch[2]) : 1;
            const lines = result.get(currentFile)!;
            for (let i = 0; i < Math.max(1, count); i++) {
                lines.add(start + i);
            }
        }
    }

    return result;
}

function getGitDiffText(
    repoRoot: string,
    mode: "staged" | "pr_diff",
    baseRef: string,
): { diffText: string; ok: boolean; warning?: string } {
    if (!fs.existsSync(path.join(repoRoot, ".git"))) {
        return {
            diffText: "",
            ok: false,
            warning: "No .git repository detected; falling back to full scan.",
        };
    }

    try {
        const args =
            mode === "staged"
                ? ["diff", "--cached", "--unified=0"]
                : ["diff", `${baseRef}...HEAD`, "--unified=0"];
        const diffText = execFileSync("git", args, {
            cwd: repoRoot,
            encoding: "utf8",
            stdio: ["ignore", "pipe", "pipe"],
        });
        return { diffText, ok: true };
    } catch (err) {
        return {
            diffText: "",
            ok: false,
            warning: `Git diff unavailable (${err instanceof Error ? err.message : "unknown"}); falling back to full scan.`,
        };
    }
}

export interface PlanContextOptions {
    mode: "full" | "staged" | "pr_diff";
    baseRef?: string;
    maxFiles?: number;
    maxDepth?: number;
}

/**
 * Bounded Bidirectional BFS Context Planner.
 * Walks both upward (callers/routes) and downward (callees/sinks) from changed lines
 * up to `maxFiles` and `maxDepth`, logging why each file was pulled into context.
 */
export function planAnalysisContext(
    ctx: ResilientProgramContext,
    callGraph: RepoCallGraph,
    options: PlanContextOptions,
): ContextPlanResult {
    const maxFiles = options.maxFiles ?? 40;
    const maxDepth = options.maxDepth ?? 5;
    const warnings: string[] = [];

    if (options.mode === "full") {
        const allFiles = new Set(ctx.sourceFiles.map((f) => f.filePath));
        return {
            effectiveMode: "full",
            changedFiles: allFiles,
            changedLinesByFile: new Map(),
            selectedFiles: allFiles,
            selectedFnIds: new Set(callGraph.functions.keys()),
            contextTrace: [...allFiles].slice(0, maxFiles).map((filePath) => ({
                filePath,
                reason: "full repository scan",
                depth: 0,
            })),
            warnings,
        };
    }

    const diffRes = getGitDiffText(
        ctx.repoRoot,
        options.mode,
        options.baseRef ?? "origin/main",
    );

    if (!diffRes.ok) {
        const fallback = planAnalysisContext(ctx, callGraph, { ...options, mode: "full" });
        if (diffRes.warning) fallback.warnings.unshift(diffRes.warning);
        return fallback;
    }

    const changedLinesByFile = parseUnifiedDiff(diffRes.diffText);
    const changedFiles = new Set(changedLinesByFile.keys());
    const selectedFiles = new Set<string>();
    const selectedFnIds = new Set<string>();
    const contextTrace: ContextItem[] = [];
    const tracedFiles = new Set<string>();

    function recordFile(filePath: string, reason: string, depth: number): boolean {
        if (selectedFiles.has(filePath)) return true;
        if (selectedFiles.size >= maxFiles) return false;
        selectedFiles.add(filePath);
        if (!tracedFiles.has(filePath)) {
            tracedFiles.add(filePath);
            contextTrace.push({ filePath, reason, depth });
        }
        return true;
    }

    const queue: Array<{ fnId: string; depth: number }> = [];
    const visitedFn = new Set<string>();

    for (const filePath of changedFiles) {
        recordFile(filePath, "modified in diff", 0);
    }

    // Seed BFS with functions overlapping any modified line
    for (const fn of callGraph.functions.values()) {
        const changedLines = changedLinesByFile.get(fn.filePath);
        if (!changedLines) continue;

        let touchesFn = false;
        for (const line of changedLines) {
            if (line >= fn.startLine && line <= fn.endLine) {
                touchesFn = true;
                break;
            }
        }
        if (touchesFn) {
            selectedFnIds.add(fn.id);
            visitedFn.add(fn.id);
            queue.push({ fnId: fn.id, depth: 0 });
        }
    }

    // Bidirectional BFS: walk callers (upward to routes/auth) and callees (downward to sinks)
    let head = 0;
    while (head < queue.length) {
        const { fnId, depth } = queue[head++]!;
        if (depth >= maxDepth) continue;

        const neighbors: Array<{ nextId: string; dir: "caller" | "callee" }> = [];
        for (const c of callGraph.callers.get(fnId) ?? []) {
            neighbors.push({ nextId: c, dir: "caller" });
        }
        for (const c of callGraph.callees.get(fnId) ?? []) {
            neighbors.push({ nextId: c, dir: "callee" });
        }

        const originFn = callGraph.functions.get(fnId);
        for (const { nextId, dir } of neighbors) {
            if (visitedFn.has(nextId)) continue;
            const nextFn = callGraph.functions.get(nextId);
            if (!nextFn) continue;

            const reason =
                dir === "caller"
                    ? `calls modified/traced ${originFn?.name ?? fnId}`
                    : `called by modified/traced ${originFn?.name ?? fnId}`;

            if (!recordFile(nextFn.filePath, reason, depth + 1)) {
                continue; // Budget reached for new files
            }

            visitedFn.add(nextId);
            selectedFnIds.add(nextId);
            queue.push({ fnId: nextId, depth: depth + 1 });
        }
    }

    return {
        effectiveMode: options.mode,
        changedFiles,
        changedLinesByFile,
        selectedFiles,
        selectedFnIds,
        contextTrace,
        warnings,
    };
}