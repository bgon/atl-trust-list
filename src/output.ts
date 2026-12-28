import { writeFile } from "node:fs/promises";
import path from "node:path";
import {
  ALLOWED_HASHES_FILENAME,
  serializeAllowedHashes,
} from "./certificate-bundles.ts";
import type {
  CertificateBundleGroup,
  GeneratedPaths,
  OutputFormat,
  TrustListOutput,
} from "./types.ts";

export const JSON_FILENAME = "C2PA-ATL-SHA-256-TRUST-LIST.json";

export function serializeJson(records: TrustListOutput[]): string {
  return JSON.stringify(records, null, 4);
}

export async function writeOutputs(
  records: TrustListOutput[],
  allowedGroups: CertificateBundleGroup[],
  outputDir: string,
  format: OutputFormat,
): Promise<GeneratedPaths> {
  const paths: GeneratedPaths = {};

  if (format === "json" || format === "both") {
    const jsonPath = path.join(outputDir, JSON_FILENAME);
    await writeFile(jsonPath, serializeJson(records), "utf8");
    paths.jsonPath = jsonPath;
  }

  if (format === "txt" || format === "both") {
    const allowedHashesPath = path.join(outputDir, ALLOWED_HASHES_FILENAME);
    await writeFile(
      allowedHashesPath,
      serializeAllowedHashes(allowedGroups),
      "utf8",
    );
    paths.allowedHashesPath = allowedHashesPath;
  }

  return paths;
}
