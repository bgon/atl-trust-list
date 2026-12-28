import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { type TestContext } from "node:test";
import {
  ALLOWED_LIST_FILENAME,
  BUNDLE_ANCHORS_FILENAME,
  MANIFEST_ANCHORS_FILENAME,
  TSA_ANCHORS_FILENAME,
  collectCertificateBundles,
  serializeAllowedHashes,
  serializeCertificateBundle,
  writeCertificateBundles,
} from "../src/certificate-bundles.ts";
import { parsePemCertificates } from "../src/certificates.ts";
import type { PemCertificate, TrustListSource } from "../src/types.ts";

function fixture(name: string): URL {
  return new URL(`./fixtures/${name}`, import.meta.url);
}

function source(
  name: string,
  filename: string,
  extension: TrustListSource["extension"] = "pem",
  description = "",
): TrustListSource {
  return {
    name,
    filename,
    extension,
    remoteHost: "",
    path: "",
    description,
    infoUrl: "",
    license: "",
  };
}

async function tempDir(t: TestContext): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "atl-bundles-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

async function copyFixture(
  dir: string,
  fixtureName: string,
  targetName: string,
): Promise<void> {
  await writeFile(
    path.join(dir, `${targetName}.pem`),
    await readFile(fixture(fixtureName), "utf8"),
  );
}

async function concatenateFixtures(
  dir: string,
  targetName: string,
  fixtureNames: string[],
): Promise<void> {
  const contents = await Promise.all(
    fixtureNames.map((name) => readFile(fixture(name), "utf8")),
  );

  await writeFile(path.join(dir, `${targetName}.pem`), contents.join("\n"));
}

async function parseFixture(fixtureName: string): Promise<PemCertificate> {
  const content = await readFile(fixture(fixtureName), "utf8");
  const certificate = parsePemCertificates(content, fixtureName)[0];

  assert.ok(certificate);
  return certificate;
}

const GENERATED_AT = new Date("2026-12-28T16:30:00.000Z");
const SEQUENCE_HEADER = [
  "# ATL Trust List Sequence: 2026-12-28T16:30:00.000Z",
  "# ---------------",
];

test("serializeCertificateBundle adds source headers and certificate comments", async () => {
  const trustAnchor = await parseFixture("valid.pem");
  const allowedCertificate = await parseFixture("end-entity.pem");
  const anchorExpires = trustAnchor.validTo.toISOString().slice(0, 10);
  const allowedExpires = allowedCertificate.validTo.toISOString().slice(0, 10);

  const expected = [
    ...SEQUENCE_HEADER,
    "# Root List",
    "# Root list description",
    "",
    "# Root List",
    `# CN="Valid Test CA", O="Unknown organization", expires:${anchorExpires}`,
    trustAnchor.pem,
    "",
    "# Leaf List",
    "# Leaf list description",
    "",
    "# Leaf List",
    `# CN="End Entity Test", O="End Entity Test Org", expires:${allowedExpires}`,
    allowedCertificate.pem,
  ].join("\n");

  assert.equal(
    serializeCertificateBundle(
      [
        {
          name: "Root List",
          description: "Root list description",
          certificates: [trustAnchor],
        },
        {
          name: "Leaf List",
          description: "Leaf list description",
          certificates: [allowedCertificate],
        },
      ],
      GENERATED_AT,
    ),
    `${expected}\n`,
  );
});

test("serializeCertificateBundle formats EKUs as identifiers and falls back to OIDs", async () => {
  const certificate = await parseFixture("dual-anchor.pem");
  const expires = certificate.validTo.toISOString().slice(0, 10);
  const group = (value: PemCertificate) => [
    {
      name: "Dual List",
      description: "Dual list description",
      certificates: [value],
    },
  ];

  const expected = [
    ...SEQUENCE_HEADER,
    "# Dual List",
    "# Dual list description",
    "",
    "# Dual List",
    `# CN="Dual Test CA", O="Dual CA Org", EKU=c2pa-kp-claimSigning;id-kp-timeStamping;, expires:${expires}`,
    certificate.pem,
  ].join("\n");

  assert.equal(
    serializeCertificateBundle(group(certificate), GENERATED_AT),
    `${expected}\n`,
  );

  const unknown = { ...certificate, extendedKeyUsage: ["1.2.3.4"] };
  assert.match(
    serializeCertificateBundle(group(unknown), GENERATED_AT),
    /EKU=1\.2\.3\.4;, expires:/,
  );
});

test("serializeCertificateBundle writes only the sequence header for empty bundles", () => {
  assert.equal(
    serializeCertificateBundle([], GENERATED_AT),
    `${SEQUENCE_HEADER.join("\n")}\n`,
  );
});

test("serializeCertificateBundle defaults the sequence timestamp to the current time", async () => {
  const certificate = await parseFixture("valid.pem");
  const before = Date.now();
  const output = serializeCertificateBundle([
    {
      name: "Root List",
      description: "Root list description",
      certificates: [certificate],
    },
  ]);
  const match = output.match(
    /^# ATL Trust List Sequence: (\S+)\n# ---------------\n/,
  );

  assert.ok(match?.[1]);
  const generatedAt = Date.parse(match[1]);

  assert.ok(generatedAt >= before);
  assert.ok(generatedAt <= Date.now());
});

test("serializeAllowedHashes writes base64 hashes with source headers and comments", async () => {
  const certificate = await parseFixture("end-entity.pem");
  const expires = certificate.validTo.toISOString().slice(0, 10);
  const hash = Buffer.from(certificate.sha256, "hex").toString("base64");

  assert.equal(hash.length, 44);

  const expected = [
    "# Leaf List",
    "# Leaf list description",
    "",
    `# CN="End Entity Test", O="End Entity Test Org", expires:${expires}`,
    hash,
  ].join("\n");

  assert.equal(
    serializeAllowedHashes([
      {
        name: "Leaf List",
        description: "Leaf list description",
        certificates: [certificate],
      },
    ]),
    `${expected}\n`,
  );
});

test("collectCertificateBundles classifies anchors by Basic Constraints and EKU", async (t) => {
  const dir = await tempDir(t);

  await concatenateFixtures(dir, "anchors", [
    "manifest-anchor.pem",
    "tsa-anchor.pem",
    "basic-ca.pem",
    "dual-anchor.pem",
  ]);
  await copyFixture(dir, "manifest-anchor.pem", "manifest-copy");
  await copyFixture(dir, "end-entity.pem", "leaf");
  await copyFixture(dir, "future.pem", "blocked");

  const blocked = await parseFixture("future.pem");
  const sources = [
    source("Anchors", "anchors", "pem", "Anchors description"),
    source("Duplicate Manifest", "manifest-copy"),
    source("Leaf", "leaf", "pem", "Leaf description"),
    source("Blocked Root", "blocked"),
    source("CSV List", "missing", "csv"),
  ];

  const bundles = await collectCertificateBundles(
    sources,
    dir,
    new Set([blocked.sha256]),
  );

  assert.equal(bundles.certificates.length, 5);
  assert.ok(
    bundles.certificates.every(
      (certificate) => certificate.sha256 !== blocked.sha256,
    ),
  );

  assert.equal(bundles.manifestAnchors.length, 1);
  assert.equal(bundles.manifestAnchors[0]?.name, "Anchors");
  assert.deepEqual(
    bundles.manifestAnchors[0]?.certificates.map(
      (certificate) => certificate.commonName,
    ),
    ["Manifest Test CA", "Basic Test CA"],
  );

  assert.equal(bundles.tsaAnchors.length, 1);
  assert.deepEqual(
    bundles.tsaAnchors[0]?.certificates.map(
      (certificate) => certificate.commonName,
    ),
    ["TSA Test CA", "Dual Test CA"],
  );

  assert.equal(bundles.bundleAnchors.length, 1);
  assert.deepEqual(
    bundles.bundleAnchors[0]?.certificates.map(
      (certificate) => certificate.commonName,
    ),
    ["Manifest Test CA", "TSA Test CA", "Basic Test CA", "Dual Test CA"],
  );

  assert.equal(bundles.allowedList.length, 1);
  assert.equal(bundles.allowedList[0]?.name, "Leaf");
  assert.equal(bundles.allowedList[0]?.description, "Leaf description");
  assert.equal(
    bundles.allowedList[0]?.certificates[0]?.commonName,
    "End Entity Test",
  );
  assert.equal(bundles.allowedList[0]?.certificates[0]?.ca, false);

  const anchorCaCertificates = bundles.caCertificatesByList.anchors ?? {};

  assert.equal(Object.keys(anchorCaCertificates).length, 4);
  assert.ok(
    Object.keys(anchorCaCertificates).every((ski) => /^[0-9a-f]{40}$/.test(ski)),
  );
  assert.ok(
    Object.values(anchorCaCertificates).every(
      (value) =>
        /^[A-Za-z0-9+/]+={0,2}$/.test(value) &&
        !value.includes("\n") &&
        !value.includes("-----BEGIN CERTIFICATE-----"),
    ),
  );
  assert.ok(
    Object.values(anchorCaCertificates).every(
      (value) => Buffer.from(value, "base64").length > 0,
    ),
  );
  assert.equal(
    Object.keys(bundles.caCertificatesByList["manifest-copy"] ?? {}).length,
    1,
  );
  assert.deepEqual(bundles.caCertificatesByList.leaf, {});
  assert.deepEqual(bundles.caCertificatesByList.blocked, {});
  assert.equal(bundles.caCertificatesByList.missing, undefined);
});

test("collectCertificateBundles treats certificates without Basic Constraints as allowed", async (t) => {
  const dir = await tempDir(t);
  await copyFixture(dir, "no-basic-constraints.pem", "leaf");
  await copyFixture(dir, "ca-no-extensions.pem", "v1-ca");

  const bundles = await collectCertificateBundles(
    [source("Leaf", "leaf"), source("V1 CA", "v1-ca")],
    dir,
  );

  assert.equal(bundles.manifestAnchors.length, 0);
  assert.equal(bundles.tsaAnchors.length, 0);
  assert.equal(bundles.bundleAnchors.length, 0);
  assert.equal(bundles.allowedList.length, 2);

  const allowed = bundles.allowedList.flatMap((group) => group.certificates);

  assert.equal(allowed.length, 2);
  assert.ok(
    allowed.every((certificate) => certificate.hasBasicConstraints === false),
  );
});

test("writeCertificateBundles writes all four PEM files with comments", async (t) => {
  const dir = await tempDir(t);
  const manifest = await parseFixture("manifest-anchor.pem");
  const tsa = await parseFixture("tsa-anchor.pem");
  const allowedCertificate = await parseFixture("end-entity.pem");

  const group = (certificates: PemCertificate[]) => [
    {
      name: "Anchor List",
      description: "Anchor list description",
      certificates,
    },
  ];

  const paths = await writeCertificateBundles(
    {
      manifestAnchors: group([manifest]),
      tsaAnchors: group([tsa]),
      bundleAnchors: group([manifest, tsa]),
      allowedList: [
        {
          name: "Leaf List",
          description: "Leaf list description",
          certificates: [allowedCertificate],
        },
      ],
      caCertificatesByList: {},
      certificates: [],
    },
    dir,
    GENERATED_AT,
  );

  assert.equal(
    paths.manifestAnchorsPath,
    path.join(dir, MANIFEST_ANCHORS_FILENAME),
  );
  assert.equal(paths.tsaAnchorsPath, path.join(dir, TSA_ANCHORS_FILENAME));
  assert.equal(
    paths.bundleAnchorsPath,
    path.join(dir, BUNDLE_ANCHORS_FILENAME),
  );
  assert.equal(paths.allowedListPath, path.join(dir, ALLOWED_LIST_FILENAME));

  const manifestAnchors = await readFile(paths.manifestAnchorsPath, "utf8");
  const tsaAnchors = await readFile(paths.tsaAnchorsPath, "utf8");
  const bundleAnchors = await readFile(paths.bundleAnchorsPath, "utf8");
  const allowedList = await readFile(paths.allowedListPath, "utf8");

  assert.match(manifestAnchors, /CN="Manifest Test CA"/);
  assert.match(tsaAnchors, /CN="TSA Test CA"/);
  assert.match(bundleAnchors, /CN="Manifest Test CA"/);
  assert.match(bundleAnchors, /CN="TSA Test CA"/);
  assert.match(allowedList, /CN="End Entity Test"/);

  assert.ok(manifestAnchors.includes('\n# Anchor List\n# CN="Manifest Test CA"'));
  assert.ok(tsaAnchors.includes('\n# Anchor List\n# CN="TSA Test CA"'));
  assert.ok(bundleAnchors.includes('\n# Anchor List\n# CN="Manifest Test CA"'));
  assert.ok(bundleAnchors.includes('\n# Anchor List\n# CN="TSA Test CA"'));
  assert.ok(allowedList.includes('\n# Leaf List\n# CN="End Entity Test"'));

  for (const content of [
    manifestAnchors,
    tsaAnchors,
    bundleAnchors,
    allowedList,
  ]) {
    assert.ok(content.startsWith(`${SEQUENCE_HEADER.join("\n")}\n`));
    assert.match(content, /-----BEGIN CERTIFICATE-----/);
    assert.ok(content.endsWith("\n"));
  }
});

test("collectCertificateBundles rejects missing PEM files", async (t) => {
  const dir = await tempDir(t);

  await assert.rejects(
    collectCertificateBundles([source("Missing", "missing")], dir),
    /Missing trust list file/,
  );
});
