import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { readFile } from "node:fs/promises";
import readline from "node:readline";
import { trustListFilePath } from "./download.ts";
import type { TrustListSource } from "./types.ts";

const CERTIFICATE_PATTERN =
  /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;

const SHA256_LINE = /^[0-9A-Fa-f]{64}$/;

const CSV_SEPARATOR = '","';

export function extractPemBlocks(content: string): string[] {
  return content.match(CERTIFICATE_PATTERN) ?? [];
}

export function pemBlockToDer(block: string): Buffer {
  const base64 = block
    .replace(/-----BEGIN CERTIFICATE-----/, "")
    .replace(/-----END CERTIFICATE-----/, "")
    .replace(/\r?\n/g, "")
    .trim();

  return Buffer.from(base64, "base64");
}

export function sha256Der(der: Uint8Array): string {
  return createHash("sha256").update(der).digest("hex").toUpperCase();
}

export function readSha256List(content: string): Set<string> {
  const hashes = new Set<string>();

  for (const line of content.split(/\r?\n/)) {
    const value = line.trim();

    if (SHA256_LINE.test(value)) {
      hashes.add(value.toUpperCase());
    }
  }

  return hashes;
}

const CCADB_COLUMNS = {
  recordType: "Certificate Record Type",
  revocation: "Revocation Status",
  sha256: "SHA-256 Fingerprint",
  derivedTrustBits: "Derived Trust Bits",
  rootTrustBits: "Trust Bits for Root Cert",
  statuses: [
    "Apple Status",
    "Chrome Status",
    "Microsoft Status",
    "Mozilla Status",
  ],
} as const;

interface CcadbIndexes {
  recordType: number;
  revocation: number;
  sha256: number;
  derivedTrustBits: number;
  rootTrustBits: number;
  statuses: number[];
}

export function splitCsvLine(line: string): string[] {
  return line.split(CSV_SEPARATOR);
}

function stripQuotes(value: string): string {
  return value.replace(/^"|"$/g, "");
}

function columnIndex(header: string[], name: string): number {
  const index = header.findIndex((value) => stripQuotes(value) === name);

  if (index === -1) {
    throw new Error(`CCADB column not found: ${name}`);
  }

  return index;
}

function buildCcadbIndexes(headerLine: string): CcadbIndexes {
  const header = splitCsvLine(headerLine);

  return {
    recordType: columnIndex(header, CCADB_COLUMNS.recordType),
    revocation: columnIndex(header, CCADB_COLUMNS.revocation),
    sha256: columnIndex(header, CCADB_COLUMNS.sha256),
    derivedTrustBits: columnIndex(header, CCADB_COLUMNS.derivedTrustBits),
    rootTrustBits: columnIndex(header, CCADB_COLUMNS.rootTrustBits),
    statuses: CCADB_COLUMNS.statuses.map((name) => columnIndex(header, name)),
  };
}

function hasRequiredTrustBits(
  values: string | undefined,
): boolean {
  return (
    values !== undefined &&
    (values.includes("Secure Email") || values.includes("Time Stamping"))
  );
}

export async function hashPemFile(filePath: string): Promise<string[]> {
  const content = await readFile(filePath, "utf8");
  const certificates = extractPemBlocks(content);

  if (certificates.length === 0) {
    console.warn(`No PEM certificate found in ${filePath}`);
    return [];
  }

  const hashes: string[] = [];
  const seen = new Set<string>();

  for (const certificate of certificates) {
    const hash = sha256Der(pemBlockToDer(certificate));

    if (seen.has(hash)) {
      console.warn(`Duplicate certificate in ${filePath}: ${hash}`);
      continue;
    }

    seen.add(hash);
    hashes.push(hash);
  }

  return hashes;
}

export async function hashCcadbFile(filePath: string): Promise<string[]> {
  const hashes: string[] = [];
  const seen = new Set<string>();
  const input = createReadStream(filePath);
  const lines = readline.createInterface({ input, crlfDelay: Infinity });

  let indexes: CcadbIndexes | undefined;
  let lineNumber = 0;

  for await (const line of lines) {
    lineNumber++;

    if (lineNumber === 1) {
      indexes = buildCcadbIndexes(line);
      continue;
    }

    if (line.trim() === "") {
      continue;
    }

    if (!indexes) {
      throw new Error(`Missing CCADB header in ${filePath}`);
    }

    const parts = splitCsvLine(line).map(stripQuotes);
    const trusted = indexes.statuses.some(
      (index) => parts[index] === "Trusted",
    );

    if (!trusted || parts[indexes.revocation] !== "Not Revoked") {
      continue;
    }

    const recordType = parts[indexes.recordType];
    let trustBits: string | undefined;

    if (recordType === "Intermediate Certificate") {
      trustBits = parts[indexes.derivedTrustBits];
    } else if (recordType === "Root Certificate") {
      trustBits = parts[indexes.rootTrustBits];
    } else {
      continue;
    }

    if (!hasRequiredTrustBits(trustBits)) {
      continue;
    }

    const hash = parts[indexes.sha256];
    if (!hash) {
      continue;
    }

    if (seen.has(hash)) {
      console.warn(`Duplicate certificate at line ${lineNumber}: ${hash}`);
      continue;
    }

    seen.add(hash);
    hashes.push(hash);
  }

  return hashes;
}

export async function hashTrustListFile(
  source: TrustListSource,
  trustedListsDir: string,
): Promise<string[]> {
  const filePath = trustListFilePath(source, trustedListsDir);

  if (source.extension === "pem") {
    return hashPemFile(filePath);
  }

  return hashCcadbFile(filePath);
}

