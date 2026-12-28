import { readFile } from "node:fs/promises";
import path from "node:path";
import { parsePemCertificates } from "./certificates.ts";
import { trustLists } from "./config.ts";
import {
  OUTSIDE_VALIDITY_LIST_FILENAME,
  mergeOutsideValidityEntries,
  readOutsideValidityList,
  writeOutsideValidityList,
} from "./outside-validity.ts";
import { trustListFilePath } from "./download.ts";
import { projectRoot } from "./paths.ts";
import type {
  CertificateStatus,
  OutsideValidityEntry,
  ValidityOptions,
  ValidityResult,
} from "./types.ts";

export async function checkCertificateValidity(
  options: ValidityOptions = {},
): Promise<ValidityResult> {
  const root = options.projectRoot ?? projectRoot;
  const trustedListsDir =
    options.trustedListsDir ?? path.join(root, "trust-lists");
  const outsideValidityListPath =
    options.outsideValidityListPath ??
    path.join(root, OUTSIDE_VALIDITY_LIST_FILENAME);
  const sources = options.sources ?? trustLists;
  const now = options.now ?? new Date();

  const invalid: OutsideValidityEntry[] = [];
  const seen = new Set<string>();
  let checked = 0;

  for (const source of sources) {
    if (source.extension !== "pem") {
      continue;
    }

    const filePath = trustListFilePath(source, trustedListsDir);
    let content: string;

    try {
      content = await readFile(filePath, "utf8");
    } catch (error) {
      throw new Error(`Missing trust list file: ${filePath}`, {
        cause: error,
      });
    }

    console.log(`Checking ${source.name}`);
    const certificates = parsePemCertificates(content, filePath);
    checked += certificates.length;

    for (const certificate of certificates) {
      if (seen.has(certificate.sha256)) {
        continue;
      }

      seen.add(certificate.sha256);

      let status: CertificateStatus | undefined;
      let date: Date | undefined;

      if (certificate.validTo.getTime() < now.getTime()) {
        status = "expired";
        date = certificate.validTo;
      } else if (certificate.validFrom.getTime() > now.getTime()) {
        status = "not-yet-valid";
        date = certificate.validFrom;
      }

      if (!status || !date) {
        continue;
      }

      invalid.push({
        sha256: certificate.sha256,
        commonName: certificate.commonName,
        status,
        date,
      });
    }
  }

  const existingContent =
    await readOutsideValidityList(outsideValidityListPath);
  const merged = mergeOutsideValidityEntries(existingContent, invalid);

  if (merged.added.length > 0) {
    await writeOutsideValidityList(outsideValidityListPath, merged.content);
  }

  return {
    checked,
    invalid,
    added: merged.added,
    outsideValidityListPath,
  };
}
