import { mkdir, stat } from "node:fs/promises";
import path from "node:path";
import {
  BLACK_LIST_FILENAME,
  applyBlackList,
  readBlackList,
} from "./black-list.ts";
import {
  collectCertificateBundles,
  writeCertificateBundles,
} from "./certificate-bundles.ts";
import { trustLists } from "./config.ts";
import { downloadTrustLists, trustListFilePath } from "./download.ts";
import { hashTrustListFile } from "./hash.ts";
import { writeOutputs } from "./output.ts";
import { projectRoot } from "./paths.ts";
import type {
  GenerateOptions,
  GenerateResult,
  TrustListOutput,
} from "./types.ts";

export async function generateTrustLists(
  options: GenerateOptions = {},
): Promise<GenerateResult> {
  const root = options.projectRoot ?? projectRoot;
  const trustedListsDir =
    options.trustedListsDir ?? path.join(root, "trust-lists");
  const outputDir = options.outputDir ?? root;
  const blackListPath =
    options.blackListPath ?? path.join(root, BLACK_LIST_FILENAME);
  const format = options.format ?? "both";
  const shouldDownload = options.download ?? true;

  await mkdir(trustedListsDir, { recursive: true });
  await mkdir(outputDir, { recursive: true });

  if (shouldDownload) {
    await downloadTrustLists(trustLists, trustedListsDir);
  }

  const records: TrustListOutput[] = [];

  for (const source of trustLists) {
    const filePath = trustListFilePath(source, trustedListsDir);
    let fileStats;

    try {
      fileStats = await stat(filePath);
    } catch {
      throw new Error(`Missing trust list file: ${filePath}`);
    }

    console.log(`Processing ${source.name}`);
    const sha256 = await hashTrustListFile(source, trustedListsDir);

    records.push({
      id: source.filename,
      name: source.name,
      description: source.description,
      infoUrl: source.infoUrl,
      sha256,
      caCertificates: {},
      lastModified: fileStats.mtime,
    });
  }

  const blacklisted = await readBlackList(blackListPath);
  const filtered = applyBlackList(records, blacklisted);

  if (filtered.excluded.length > 0) {
    console.log(
      `Excluded ${filtered.excluded.length} blacklisted certificate(s)`,
    );
  }

  const bundles = await collectCertificateBundles(
    trustLists,
    trustedListsDir,
    blacklisted,
  );

  const outputRecords = filtered.records.map((record) => ({
    ...record,
    caCertificates: bundles.caCertificatesByList[record.id] ?? {},
  }));
  const paths = await writeOutputs(
    outputRecords,
    bundles.allowedList,
    outputDir,
    format,
  );
  const bundlePaths = await writeCertificateBundles(bundles, outputDir);

  return {
    records: outputRecords,
    excluded: filtered.excluded,
    ...paths,
    ...bundlePaths,
  };
}
