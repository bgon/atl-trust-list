import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { trustLists } from "./config.ts";
import { trustListFilePath } from "./download.ts";
import { hashTrustListFile } from "./hash.ts";
import { projectRoot } from "./paths.ts";
import type {
  ReadmeUpdateOptions,
  ReadmeUpdateResult,
  TrustListSource,
  TrustListSummary,
} from "./types.ts";

export const README_FILENAME = "README.md";
export const TRUSTED_LISTS_START = "<!-- trusted-lists:start -->";
export const TRUSTED_LISTS_END = "<!-- trusted-lists:end -->";

function escapeTableCell(value: string): string {
  return value.replace(/\s+/g, " ").replace(/\|/g, "\\|").trim();
}

export function renderTrustedListsTable(
  summaries: TrustListSummary[],
): string {
  const lines = [
    "| Filename | Description | Entries |",
    "| --- | --- | ---: |",
  ];

  for (const summary of summaries) {
    lines.push(
      `| \`${escapeTableCell(summary.filename)}\` | ` +
        `${escapeTableCell(summary.description)} | ${summary.entries} |`,
    );
  }

  return lines.join("\n");
}

function markerIndex(content: string, marker: string): number {
  const index = content.indexOf(marker);

  if (index === -1) {
    throw new Error(`README marker not found: ${marker}`);
  }

  if (content.indexOf(marker, index + marker.length) !== -1) {
    throw new Error(`README marker found more than once: ${marker}`);
  }

  return index;
}

function replaceMarkedTable(
  content: string,
  startMarker: string,
  endMarker: string,
  table: string,
): string {
  const start = markerIndex(content, startMarker);
  const end = markerIndex(content, endMarker);

  if (end < start) {
    throw new Error(`${endMarker} must appear after ${startMarker}`);
  }

  const before = content.slice(0, start + startMarker.length);
  const after = content.slice(end);

  return `${before}\n${table}\n${after}`;
}

export function replaceTrustedListsTable(
  content: string,
  table: string,
): string {
  return replaceMarkedTable(
    content,
    TRUSTED_LISTS_START,
    TRUSTED_LISTS_END,
    table,
  );
}

export async function summarizeTrustLists(
  sources: TrustListSource[] = trustLists,
  trustedListsDir: string = path.join(projectRoot, "trust-lists"),
): Promise<TrustListSummary[]> {
  const summaries: TrustListSummary[] = [];

  for (const source of sources) {
    let entries: number;

    try {
      entries = (await hashTrustListFile(source, trustedListsDir)).length;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        const filePath = trustListFilePath(source, trustedListsDir);

        throw new Error(
          `Missing trust list file: ${filePath}. Run pnpm generate first.`,
          { cause: error },
        );
      }

      throw error;
    }

    summaries.push({
      filename: source.filename,
      description: source.description,
      entries,
    });
  }

  return summaries;
}

export async function updateReadme(
  options: ReadmeUpdateOptions = {},
): Promise<ReadmeUpdateResult> {
  const root = options.projectRoot ?? projectRoot;
  const readmePath = options.readmePath ?? path.join(root, README_FILENAME);
  const trustedListsDir =
    options.trustedListsDir ?? path.join(root, "trust-lists");

  const summaries = await summarizeTrustLists(
    options.sources ?? trustLists,
    trustedListsDir,
  );

  let content: string;

  try {
    content = await readFile(readmePath, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      throw new Error(`Missing README file: ${readmePath}`, { cause: error });
    }

    throw error;
  }

  const table = renderTrustedListsTable(summaries);
  const updated = replaceTrustedListsTable(content, table);

  if (updated === content) {
    return { readmePath, changed: false };
  }

  await writeFile(readmePath, updated, "utf8");

  return { readmePath, changed: true };
}
