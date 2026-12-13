import type { Severity, SinkNode } from "@proofgate/types";

export interface CvssResult {
    score: number;
    severity: Severity;
    vector: string;
}

export function severityFromScore(score: number): Severity {
    if (score >= 9.0) return "CRITICAL";
    if (score >= 7.0) return "HIGH";
    if (score >= 4.0) return "MEDIUM";
    if (score > 0) return "LOW";
    return "INFO";
}

/** Deterministic CVSS 3.1 scoring based on vulnerability class, reachability, and auth guard. */
export function computeDeterministicCvss(
    category: SinkNode["category"] | "missing_auth" | "secret" | "config",
    isAuthenticated: boolean,
    isUnknown = false,
): CvssResult {
    const pr = isAuthenticated ? "L" : "N";
    let score = 5.3;
    let ac = "L";
    let c = "L";
    let i = "L";

    switch (category) {
        case "sqli":
        case "cmd_exec":
            score = isAuthenticated ? 8.1 : 9.1;
            c = "H";
            i = "H";
            break;
        case "nosqli":
        case "ssrf":
        case "path_traversal":
            score = isAuthenticated ? 6.5 : 8.2;
            c = "H";
            i = "L";
            break;
        case "missing_auth":
            score = 7.5;
            c = "H";
            i = "L";
            break;
        case "secret":
            score = 7.8;
            c = "H";
            i = "N";
            break;
        case "open_redirect":
        case "idor_hint":
            score = 5.4;
            ac = isUnknown ? "H" : "L";
            break;
        case "config":
        case "xss":
            score = 5.3;
            break;
    }

    if (isUnknown && score >= 7.0) {
        score = Number((score - 1.0).toFixed(1));
        ac = "H";
    }

    const vector = `CVSS:3.1/AV:N/AC:${ac}/PR:${pr}/UI:N/S:U/C:${c}/I:${i}/A:N`;
    return { score, severity: severityFromScore(score), vector };
}