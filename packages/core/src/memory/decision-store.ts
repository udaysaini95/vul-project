import fs from "node:fs";
import path from "node:path";
import {
    DecisionFileSchema,
    type DecisionFile,
    type DecisionRecord,
    type Finding,
} from "@proofgate/types";

export function getDecisionsFilePath(repoRoot: string): string {
    return path.join(repoRoot, ".proofgate", "decisions.json");
}

export function loadDecisions(repoRoot: string): {
    file: DecisionFile;
    warnings: string[];
} {
    const filePath = getDecisionsFilePath(repoRoot);
    const warnings: string[] = [];

    if (!fs.existsSync(filePath)) {
        return { file: { schemaVersion: 1, decisions: [] }, warnings };
    }

    try {
        const parsed = DecisionFileSchema.parse(JSON.parse(fs.readFileSync(filePath, "utf8")));
        return { file: parsed, warnings };
    } catch {
        warnings.push("Could not parse .proofgate/decisions.json; treating decision memory as empty.");
        return { file: { schemaVersion: 1, decisions: [] }, warnings };
    }
}

export function saveDecisions(repoRoot: string, decisionFile: DecisionFile): void {
    const filePath = getDecisionsFilePath(repoRoot);
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const tempPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tempPath, JSON.stringify(decisionFile, null, 2), "utf8");
    fs.renameSync(tempPath, filePath);
}

/**
 * Reconcile findings against AST-hashed decision memory:
 * - Active + exact astHash match -> suppressed
 * - Same (ruleCwe, filePath, symbolName) but astHash changed -> suspended_drift (re-opened!)
 */
export function reconcileWithDecisionMemory(
    findings: Finding[],
    decisionFile: DecisionFile,
): {
    activeFindings: Finding[];
    suppressedCount: number;
    driftedDecisionIds: string[];
} {
    const now = Date.now();
    const activeFindings: Finding[] = [];
    let suppressedCount = 0;
    const driftedDecisionIds: string[] = [];

    for (const finding of findings) {
        const exactMatch = decisionFile.decisions.find(
            (d) =>
                d.status === "active" &&
                d.ruleCwe === finding.cwe &&
                d.astHash === finding.astHash &&
                (!d.expiresAt || Date.parse(d.expiresAt) > now),
        );

        if (exactMatch) {
            suppressedCount++;
            continue;
        }

        const driftedMatch = decisionFile.decisions.find(
            (d) =>
                d.status === "active" &&
                d.ruleCwe === finding.cwe &&
                d.filePath === finding.filePath &&
                d.symbolName === finding.symbolName &&
                d.astHash !== finding.astHash,
        );

        if (driftedMatch) {
            driftedMatch.status = "suspended_drift";
            driftedDecisionIds.push(driftedMatch.id);
            finding.evidence.push(
                `Decision ${driftedMatch.id} suspended due to AST code drift; requires re-review.`,
            );
            finding.status = "needs_human_review";
        }

        activeFindings.push(finding);
    }

    return { activeFindings, suppressedCount, driftedDecisionIds };
}

export function createDecisionRecord(
    finding: Finding,
    decisionType: DecisionRecord["decisionType"],
    rationale: string,
    decidedBy: string,
): DecisionRecord {
    return {
        id: `D-${Date.now()}`,
        ruleCwe: finding.cwe,
        filePath: finding.filePath,
        symbolName: finding.symbolName,
        astHash: finding.astHash,
        decisionType,
        rationale,
        decidedBy,
        status: "active",
        createdAt: new Date().toISOString(),
        expiresAt: null,
    };
}