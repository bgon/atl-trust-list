import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import {
  ALLOWED_HASHES_FILENAME,
  serializeAllowedHashes,
} from "../src/certificate-bundles.ts";
import {
  JSON_FILENAME,
  serializeJson,
  writeOutputs,
} from "../src/output.ts";
import type {
  CertificateBundleGroup,
  PemCertificate,
  TrustListOutput,
} from "../src/types.ts";

const HASH_A = "00".repeat(32);
const HASH_B =
  "D202E09B61C1ECA56CFD89EA5A32F283E873EC111EA1E40C18B1D54E9F46B3BB";

const records: TrustListOutput[] = [
  {
    id: "list-a",
    name: "List A",
    description: "First list",
    infoUrl: "https://example.com/a",
    sha256: [HASH_A, HASH_B],
    caCertificates: {
      "da7be1bdb42c8a85e010d66b9ac74af1fadff637": "Q0VSVElGSUNBVEU=",
    },
    lastModified: new Date("2026-01-02T03:04:05.000Z"),
  },
  {
    id: "list-b",
    name: "Empty List",
    description: "No certificates",
    infoUrl: "https://example.com/b",
    sha256: [],
    caCertificates: {},
    lastModified: new Date("2026-01-02T03:04:05.000Z"),
  },
];

function certificate(
  sha256: string,
  commonName: string,
  organization: string,
): PemCertificate {
  return {
    sha256,
    commonName,
    organization,
    ca: false,
    hasBasicConstraints: false,
    extendedKeyUsage: [],
    subjectKeyIdentifier: null,
    pem: "",
    validFrom: new Date("2020-01-01T00:00:00.000Z"),
    validTo: new Date("2030-01-01T00:00:00.000Z"),
  };
}

const allowedGroups: CertificateBundleGroup[] = [
  {
    name: "List A",
    description: "First list",
    certificates: [
      certificate(HASH_A, "Certificate A", "Organization A"),
      certificate(HASH_B, "Certificate B", "Organization B"),
    ],
  },
];

test("serializeJson includes every list including empty ones", () => {
  const parsed = JSON.parse(serializeJson(records)) as TrustListOutput[];

  assert.equal(parsed.length, 2);
  assert.equal(parsed[0]?.id, "list-a");
  assert.deepEqual(parsed[0]?.sha256, [HASH_A, HASH_B]);
  assert.equal(
    parsed[0]?.caCertificates["da7be1bdb42c8a85e010d66b9ac74af1fadff637"],
    "Q0VSVElGSUNBVEU=",
  );
  assert.equal(parsed[1]?.id, "list-b");
  assert.deepEqual(parsed[1]?.sha256, []);
  assert.deepEqual(parsed[1]?.caCertificates, {});
});

test("writeOutputs writes JSON and allowed hashes files", async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), "atl-output-"));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const paths = await writeOutputs(records, allowedGroups, dir, "both");

  assert.equal(paths.jsonPath, path.join(dir, JSON_FILENAME));
  assert.equal(
    paths.allowedHashesPath,
    path.join(dir, ALLOWED_HASHES_FILENAME),
  );
  assert.equal(await readFile(paths.jsonPath, "utf8"), serializeJson(records));
  assert.equal(
    await readFile(paths.allowedHashesPath, "utf8"),
    serializeAllowedHashes(allowedGroups),
  );
});
