import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import {
  certificateName,
  certificateOrganization,
  parsePemCertificates,
} from "../src/certificates.ts";
import {
  extractPemBlocks,
  pemBlockToDer,
  sha256Der,
} from "../src/hash.ts";

function fixture(name: string): URL {
  return new URL(`./fixtures/${name}`, import.meta.url);
}

test("parsePemCertificates extracts names, dates, and SHA-256 hashes", async () => {
  const content = await readFile(fixture("expired.pem"), "utf8");
  const certificates = parsePemCertificates(content, "expired.pem");

  assert.equal(certificates.length, 1);

  const certificate = certificates[0];
  const block = extractPemBlocks(content)[0];

  assert.ok(certificate);
  assert.ok(block);
  assert.equal(certificate.commonName, "Expired Test CA");
  assert.equal(
    certificate.validFrom.toISOString(),
    "2020-01-01T00:00:00.000Z",
  );
  assert.equal(
    certificate.validTo.toISOString(),
    "2021-01-01T00:00:00.000Z",
  );
  assert.equal(certificate.sha256, sha256Der(pemBlockToDer(block)));
  assert.equal(certificate.ca, true);
  assert.equal(certificate.organization, "Unknown organization");
});

test("parsePemCertificates exposes CA status, organization, and PEM block", async () => {
  const content = await readFile(fixture("end-entity.pem"), "utf8");
  const certificates = parsePemCertificates(content, "end-entity.pem");

  assert.equal(certificates.length, 1);

  const certificate = certificates[0];

  assert.ok(certificate);
  assert.equal(certificate.commonName, "End Entity Test");
  assert.equal(certificate.organization, "End Entity Test Org");
  assert.equal(certificate.ca, false);
  assert.match(certificate.pem, /^-----BEGIN CERTIFICATE-----\n/);
  assert.match(certificate.pem, /-----END CERTIFICATE-----$/);
});

test("parsePemCertificates exposes Basic Constraints and EKU OIDs", async () => {
  const manifest = parsePemCertificates(
    await readFile(fixture("manifest-anchor.pem"), "utf8"),
  )[0];
  const tsa = parsePemCertificates(
    await readFile(fixture("tsa-anchor.pem"), "utf8"),
  )[0];
  const legacy = parsePemCertificates(
    await readFile(fixture("basic-ca.pem"), "utf8"),
  )[0];

  assert.ok(manifest);
  assert.ok(tsa);
  assert.ok(legacy);
  assert.equal(manifest.hasBasicConstraints, true);
  assert.equal(manifest.ca, true);
  assert.deepEqual(manifest.extendedKeyUsage, ["1.3.6.1.4.1.62558.2.1"]);
  assert.equal(
    manifest.subjectKeyIdentifier,
    "ffe849e27230055cf6cfeb4fd9c10464ab9f35c0",
  );
  assert.equal(tsa.hasBasicConstraints, true);
  assert.equal(tsa.ca, true);
  assert.deepEqual(tsa.extendedKeyUsage, ["1.3.6.1.5.5.7.3.8"]);
  assert.equal(
    tsa.subjectKeyIdentifier,
    "6d5d55a18f91b15d9517e600fba41026c09fa053",
  );
  assert.equal(legacy.hasBasicConstraints, true);
  assert.equal(legacy.ca, true);
  assert.deepEqual(legacy.extendedKeyUsage, []);
  assert.equal(
    legacy.subjectKeyIdentifier,
    "3ca57f45741a7f3abc67853049e4cf7b5cad82dc",
  );
});

test("certificateOrganization prefers O and falls back to OU", () => {
  assert.equal(
    certificateOrganization("C=US\nO=Example Org\nOU=Example Unit"),
    "Example Org",
  );
  assert.equal(certificateOrganization("C=US\nOU=Example Unit"), "Example Unit");
  assert.equal(certificateOrganization("C=US"), "Unknown organization");
});

test("certificateName falls back to the organization when CN is missing", () => {
  assert.equal(
    certificateName("C=CH\nO=Fallback Test Org"),
    "Fallback Test Org",
  );
});

test("certificateName prefers CN and unescapes subject values", () => {
  assert.equal(
    certificateName('C=US\nO=Fastly\\, Inc.\nCN=Example \\"Quoted\\" CA'),
    'Example "Quoted" CA',
  );
});

test("certificateName falls back to the full subject", () => {
  assert.equal(certificateName("C=US\nST=California"), "C=US, ST=California");
  assert.equal(certificateName(""), "Unknown certificate");
});
