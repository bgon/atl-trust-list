import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { hashCcadbFile, hashPemFile } from "../src/hash.ts";

function pemFor(bytes: Buffer): string {
  return [
    "-----BEGIN CERTIFICATE-----",
    bytes.toString("base64"),
    "-----END CERTIFICATE-----",
  ].join("\n");
}

function sha256(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex").toUpperCase();
}

async function tempDir(t: TestContext): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "atl-test-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

test("hashPemFile hashes and deduplicates certificates", async (t) => {
  const dir = await tempDir(t);
  const first = Buffer.from("first certificate");
  const second = Buffer.from("second certificate");
  const filePath = path.join(dir, "list.pem");

  await writeFile(
    filePath,
    [pemFor(first), pemFor(first), pemFor(second)].join("\n"),
  );

  const hashes = await hashPemFile(filePath);

  assert.deepEqual(hashes, [sha256(first), sha256(second)]);
});

test("hashPemFile returns an empty list when no certificates exist", async (t) => {
  const dir = await tempDir(t);
  const filePath = path.join(dir, "empty.pem");
  await writeFile(filePath, "");

  const hashes = await hashPemFile(filePath);

  assert.deepEqual(hashes, []);
});

const CCADB_HEADER = [
  "Certificate Record Type",
  "Apple Status",
  "Chrome Status",
  "Microsoft Status",
  "Mozilla Status",
  "Revocation Status",
  "SHA-256 Fingerprint",
  "Derived Trust Bits",
  "Trust Bits for Root Cert",
];

interface CcadbRow {
  recordType: string;
  statuses?: [string, string, string, string];
  revocation?: string;
  hash: string;
  derivedTrustBits?: string;
  rootTrustBits?: string;
}

function csvLine(fields: string[]): string {
  return `"${fields.join('","')}"`;
}

function ccadbRow(row: CcadbRow): string {
  const statuses = row.statuses ?? [
    "Trusted",
    "Not Included",
    "Not Included",
    "Not Included",
  ];

  return csvLine([
    row.recordType,
    ...statuses,
    row.revocation ?? "Not Revoked",
    row.hash,
    row.derivedTrustBits ?? "",
    row.rootTrustBits ?? "",
  ]);
}

test("hashCcadbFile selects trusted roots and intermediates", async (t) => {
  const dir = await tempDir(t);
  const filePath = path.join(dir, "ccadb.csv");

  const rootEmail = "A".repeat(64);
  const intermediateTimestamp = "B".repeat(64);
  const rootTlsOnly = "C".repeat(64);
  const revoked = "D".repeat(64);
  const notTrusted = "E".repeat(64);

  const rows = [
    ccadbRow({
      recordType: "Root Certificate",
      hash: rootEmail,
      rootTrustBits: "Secure Email",
    }),
    ccadbRow({
      recordType: "Intermediate Certificate",
      statuses: ["Not Included", "Not Included", "Trusted", "Not Included"],
      hash: intermediateTimestamp,
      derivedTrustBits: "Time Stamping",
    }),
    ccadbRow({
      recordType: "Root Certificate",
      hash: rootTlsOnly,
      rootTrustBits: "Server Authentication",
    }),
    ccadbRow({
      recordType: "Root Certificate",
      revocation: "Revoked",
      hash: revoked,
      rootTrustBits: "Secure Email",
    }),
    ccadbRow({
      recordType: "Root Certificate",
      statuses: [
        "Not Included",
        "Not Included",
        "Not Included",
        "Not Included",
      ],
      hash: notTrusted,
      rootTrustBits: "Secure Email",
    }),
    ccadbRow({
      recordType: "Root Certificate",
      hash: rootEmail,
      rootTrustBits: "Secure Email",
    }),
  ];

  await writeFile(
    filePath,
    [csvLine(CCADB_HEADER), ...rows].join("\n"),
    "utf8",
  );

  const hashes = await hashCcadbFile(filePath);

  assert.deepEqual(hashes, [rootEmail, intermediateTimestamp]);
});

