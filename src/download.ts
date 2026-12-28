import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import type { TrustListSource } from "./types.ts";

const DOWNLOAD_TIMEOUT_MS = 60_000;

export function isLocalList(source: TrustListSource): boolean {
  return source.remoteHost.trim() === "" && source.path.trim() === "";
}

export function trustListFilePath(
  source: TrustListSource,
  trustedListsDir: string,
): string {
  return path.join(
    trustedListsDir,
    `${source.filename}.${source.extension}`,
  );
}

export async function downloadList(
  source: TrustListSource,
  trustedListsDir: string,
): Promise<void> {
  if (isLocalList(source)) {
    console.log(`Local list: ${source.name}`);
    return;
  }

  const url = `${source.remoteHost}${source.path}`;
  const response = await fetch(url, {
    signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS),
  });

  if (!response.ok) {
    throw new Error(
      `Failed to fetch ${url}: ${response.status} ${response.statusText}`,
    );
  }

  const data = Buffer.from(await response.arrayBuffer());
  await writeFile(trustListFilePath(source, trustedListsDir), data);
  console.log(`Downloaded ${source.name} (${(data.length / 1024).toFixed(2)} KB)`);
}

export async function downloadTrustLists(
  sources: TrustListSource[],
  trustedListsDir: string,
): Promise<void> {
  await mkdir(trustedListsDir, { recursive: true });

  const results = await Promise.allSettled(
    sources.map((source) => downloadList(source, trustedListsDir)),
  );

  for (const [index, result] of results.entries()) {
    if (result.status === "rejected") {
      const source = sources[index];
      console.error(
        `Failed to download ${source?.name ?? "unknown list"}:`,
        result.reason,
      );
    }
  }
}
