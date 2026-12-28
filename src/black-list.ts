import { readFile } from "node:fs/promises";
import { readSha256List } from "./hash.ts";
import type { TrustListOutput } from "./types.ts";

export const BLACK_LIST_FILENAME = "black_list.txt";

export async function readBlackList(filePath: string): Promise<Set<string>> {
  try {
    return readSha256List(await readFile(filePath, "utf8"));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return new Set();
    }

    throw error;
  }
}

export function applyBlackList(
  records: TrustListOutput[],
  blacklisted: ReadonlySet<string>,
): { records: TrustListOutput[]; excluded: string[] } {
  const excluded = new Set<string>();

  const filtered = records.map((record) => {
    const sha256 = record.sha256.filter((hash) => {
      const normalized = hash.toUpperCase();

      if (blacklisted.has(normalized)) {
        excluded.add(normalized);
        return false;
      }

      return true;
    });

    return { ...record, sha256 };
  });

  return { records: filtered, excluded: [...excluded] };
}
