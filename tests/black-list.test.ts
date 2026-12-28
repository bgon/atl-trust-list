import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { type TestContext } from "node:test";
import {
  applyBlackList,
  readBlackList,
} from "../src/black-list.ts";
import { readSha256List } from "../src/hash.ts";
import type { TrustListOutput } from "../src/types.ts";

const blockedHash = "A".repeat(64);
const allowedHash = "B".repeat(64);
const sharedHash = "C".repeat(64);

function record(id: string, sha256: string[]): TrustListOutput {
  return {
    id,
    name: id,
    description: "",
    infoUrl: "",
    sha256,
    caCertificates: {},
    lastModified: new Date("2026-01-01T00:00:00.000Z"),
  };
}

async function tempDir(t: TestContext): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "atl-black-list-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

test("readSha256List ignores comments and normalizes hashes", () => {
  const content = [
    '# "NIKON", compromised 2025-09-05',
    `  ${blockedHash.toLowerCase()}  `,
    "",
    "not a hash",
  ].join("\n");

  assert.deepEqual(readSha256List(content), new Set([blockedHash]));
});

test("readBlackList treats a missing file as empty", async (t) => {
  const dir = await tempDir(t);
  const hashes = await readBlackList(path.join(dir, "missing.txt"));

  assert.deepEqual(hashes, new Set());
});

test("readBlackList reads hashes from a file without a trailing newline", async (t) => {
  const dir = await tempDir(t);
  const filePath = path.join(dir, "black_list.txt");
  await writeFile(filePath, `# comment\n${blockedHash}`);

  assert.deepEqual(await readBlackList(filePath), new Set([blockedHash]));
});

test("applyBlackList removes matching hashes from every list", () => {
  const records = [
    record("list-a", [blockedHash, allowedHash, sharedHash]),
    record("list-b", [sharedHash]),
  ];

  const result = applyBlackList(records, new Set([blockedHash, sharedHash]));

  assert.deepEqual(
    result.records.map((entry) => entry.sha256),
    [[allowedHash], []],
  );
  assert.deepEqual(result.excluded, [blockedHash, sharedHash]);
  assert.equal(result.records[0]?.id, "list-a");
  assert.equal(
    result.records[0]?.lastModified.toISOString(),
    "2026-01-01T00:00:00.000Z",
  );
});
