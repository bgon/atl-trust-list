import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { type TestContext } from "node:test";
import { checkCertificateValidity } from "../src/validity.ts";
import type { TrustListSource } from "../src/types.ts";

function fixture(name: string): URL {
  return new URL(`./fixtures/${name}`, import.meta.url);
}

function source(name: string, filename: string): TrustListSource {
  return {
    name,
    filename,
    extension: "pem",
    remoteHost: "",
    path: "",
    description: "",
    infoUrl: "",
    license: "",
  };
}

async function tempDir(t: TestContext): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "atl-validity-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

async function copyFixture(dir: string, name: string): Promise<void> {
  await writeFile(
    path.join(dir, `${name}.pem`),
    await readFile(fixture(`${name}.pem`), "utf8"),
  );
}

test("checkCertificateValidity updates the outside validity list with invalid certificates", async (t) => {
  const dir = await tempDir(t);
  const outsideValidityListPath = path.join(dir, "outside_validity_list.txt");

  for (const name of ["expired", "valid", "future", "no-cn"]) {
    await copyFixture(dir, name);
  }

  await copyFixture(dir, "expired");
  const sources = [
    source("Expired List", "expired"),
    source("Valid List", "valid"),
    source("Future List", "future"),
    source("No CN List", "no-cn"),
    source("Duplicate List", "expired"),
  ];

  const result = await checkCertificateValidity({
    trustedListsDir: dir,
    outsideValidityListPath,
    sources,
    now: new Date("2026-10-25T00:00:00.000Z"),
  });

  assert.equal(result.checked, 5);
  assert.equal(result.invalid.length, 3);
  assert.deepEqual(
    result.added.map((entry) => [entry.commonName, entry.status]),
    [
      ["Expired Test CA", "expired"],
      ["Future Test CA", "not-yet-valid"],
      ["Fallback Test Org", "expired"],
    ],
  );

  const content = await readFile(outsideValidityListPath, "utf8");

  assert.match(
    content,
    /# "Expired Test CA", expired 2021-01-01\n[0-9A-F]{64}/,
  );
  assert.match(
    content,
    /# "Future Test CA", not yet valid 2030-01-01\n[0-9A-F]{64}/,
  );
  assert.match(
    content,
    /# "Fallback Test Org", expired 2021-01-01\n[0-9A-F]{64}/,
  );
});

test("checkCertificateValidity is idempotent", async (t) => {
  const dir = await tempDir(t);
  const outsideValidityListPath = path.join(dir, "outside_validity_list.txt");
  const sources = [source("Expired List", "expired")];

  await copyFixture(dir, "expired");

  const options = {
    trustedListsDir: dir,
    outsideValidityListPath,
    sources,
    now: new Date("2026-10-25T00:00:00.000Z"),
  };

  const first = await checkCertificateValidity(options);
  const content = await readFile(outsideValidityListPath, "utf8");
  const second = await checkCertificateValidity(options);

  assert.equal(first.added.length, 1);
  assert.equal(second.added.length, 0);
  assert.equal(await readFile(outsideValidityListPath, "utf8"), content);
});

test("checkCertificateValidity rejects missing PEM files", async (t) => {
  const dir = await tempDir(t);

  await assert.rejects(
    checkCertificateValidity({
      trustedListsDir: dir,
      outsideValidityListPath: path.join(dir, "outside_validity_list.txt"),
      sources: [source("Missing List", "missing")],
      now: new Date("2026-10-25T00:00:00.000Z"),
    }),
    /Missing trust list file/,
  );
});
