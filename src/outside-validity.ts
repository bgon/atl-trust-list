import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { readSha256List } from "./hash.ts";
import type { OutsideValidityEntry } from "./types.ts";

export const OUTSIDE_VALIDITY_LIST_FILENAME = "outside_validity_list.txt";

export function formatOutsideValidityDate(date: Date): string {
  return date.toISOString().slice(0, 10);
}

export function formatOutsideValidityEntry(
  entry: OutsideValidityEntry,
): string {
  const label = entry.status === "expired" ? "expired" : "not yet valid";
  const name = entry.commonName.replaceAll('"', '\\"');

  return `# "${name}", ${label} ${formatOutsideValidityDate(entry.date)}\n${entry.sha256}`;
}

export function readOutsideValidityHashes(content: string): Set<string> {
  return readSha256List(content);
}

export function mergeOutsideValidityEntries(
  existingContent: string,
  entries: OutsideValidityEntry[],
): { content: string; added: OutsideValidityEntry[] } {
  const hashes = readOutsideValidityHashes(existingContent);
  const added: OutsideValidityEntry[] = [];

  for (const entry of entries) {
    const sha256 = entry.sha256.toUpperCase();

    if (hashes.has(sha256)) {
      continue;
    }

    hashes.add(sha256);
    added.push({ ...entry, sha256 });
  }

  if (added.length === 0) {
    return { content: existingContent, added };
  }

  const blocks = added.map(formatOutsideValidityEntry);
  const base = existingContent.trimEnd();
  const content =
    base.length > 0
      ? `${base}\n\n${blocks.join("\n\n")}\n`
      : `${blocks.join("\n\n")}\n`;

  return { content, added };
}

export async function readOutsideValidityList(
  filePath: string,
): Promise<string> {
  try {
    return await readFile(filePath, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return "";
    }

    throw error;
  }
}

export async function writeOutsideValidityList(
  filePath: string,
  content: string,
): Promise<void> {
  await mkdir(path.dirname(filePath), { recursive: true });
  await writeFile(filePath, content, "utf8");
}
