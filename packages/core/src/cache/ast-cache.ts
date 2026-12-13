import fs from "node:fs";
import path from "node:path";
import type { LoadedSourceFile } from "../adapters/ts-program.js";

export const ENGINE_CACHE_VERSION = "0.1.0";

export interface CachedFileEntry {
    contentHash: string;
    routeCount: number;
    functionCount: number;
    updatedAt: string;
}

export interface AstCacheStore {
    engineVersion: string;
    files: Record<string, CachedFileEntry>;
}

export function getCacheFilePath(repoRoot: string): string {
    return path.join(repoRoot, ".proofgate", "cache.json");
}

/** Load cache safely; automatically resets if corrupted or from an older engine version. */
export function loadAstCache(repoRoot: string): {
    store: AstCacheStore;
    warnings: string[];
} {
    const cachePath = getCacheFilePath(repoRoot);
    const warnings: string[] = [];

    if (!fs.existsSync(cachePath)) {
        return {
            store: { engineVersion: ENGINE_CACHE_VERSION, files: {} },
            warnings,
        };
    }

    try {
        const raw = fs.readFileSync(cachePath, "utf8");
        const parsed = JSON.parse(raw) as Partial<AstCacheStore>;
        if (
            parsed.engineVersion !== ENGINE_CACHE_VERSION ||
            typeof parsed.files !== "object" ||
            parsed.files === null
        ) {
            warnings.push("Cache version mismatch; rebuilding incremental AST cache.");
            return {
                store: { engineVersion: ENGINE_CACHE_VERSION, files: {} },
                warnings,
            };
        }
        return {
            store: { engineVersion: ENGINE_CACHE_VERSION, files: parsed.files },
            warnings,
        };
    } catch {
        warnings.push("Corrupted .proofgate/cache.json detected; automatically rebuilding cache.");
        try {
            fs.unlinkSync(cachePath);
        } catch {
            // Ignore cleanup failure
        }
        return {
            store: { engineVersion: ENGINE_CACHE_VERSION, files: {} },
            warnings,
        };
    }
}

/** Write cache atomically via temp file + rename so crashes never corrupt JSON. */
export function saveAstCache(repoRoot: string, store: AstCacheStore): void {
    const cachePath = getCacheFilePath(repoRoot);
    fs.mkdirSync(path.dirname(cachePath), { recursive: true });
    const tempPath = `${cachePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tempPath, JSON.stringify(store, null, 2), "utf8");
    fs.renameSync(tempPath, cachePath);
}

/** Identify unchanged cache hits vs. changed/missing files to re-index. */
export function computeCacheDelta(
    sourceFiles: LoadedSourceFile[],
    store: AstCacheStore,
): { unchangedFiles: string[]; changedFiles: string[] } {
    const unchangedFiles: string[] = [];
    const changedFiles: string[] = [];

    for (const sf of sourceFiles) {
        const cached = store.files[sf.filePath];
        if (cached && cached.contentHash === sf.contentHash) {
            unchangedFiles.push(sf.filePath);
        } else {
            changedFiles.push(sf.filePath);
        }
    }

    return { unchangedFiles, changedFiles };
}