import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test, { type TestContext } from "node:test";
import {
  TRUSTED_LISTS_END,
  TRUSTED_LISTS_START,
  renderTrustedListsTable,
  replaceTrustedListsTable,
  summarizeTrustLists,
  updateReadme,
} from "../src/readme.ts";
import type { TrustListSource, TrustListSummary } from "../src/types.ts";

function source(filename: string, description = ""): TrustListSource {
  return {
    name: filename,
    filename,
    extension: "pem",
    remoteHost: "",
    path: "",
    description,
    infoUrl: "",
    license: "",
  };
}

function pemFor(value: string): string {
  return [
    "-----BEGIN CERTIFICATE-----",
    Buffer.from(value).toString("base64"),
    "-----END CERTIFICATE-----",
  ].join("\n");
}

async function tempDir(t: TestContext): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "atl-readme-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

test("renderTrustedListsTable renders and escapes table cells", () => {
  const summaries: TrustListSummary[] = [
    {
      filename: "list-a",
      description: "First | list\nwith a line break",
      entries: 2,
    },
    {
      filename: "list-b",
      description: "Second list",
      entries: 0,
    },
  ];

  assert.equal(
    renderTrustedListsTable(summaries),
    [
      "| Filename | Description | Entries |",
      "| --- | --- | ---: |",
      "| `list-a` | First \\| list with a line break | 2 |",
      "| `list-b` | Second list | 0 |",
    ].join("\n"),
  );
});

test("replaceTrustedListsTable replaces only the marked region", () => {
  const table = [
    "| Filename | Description | Entries |",
    "| --- | --- | ---: |",
    "| `list-a` | List A | 2 |",
  ].join("\n");
  const original = [
    "# Readme",
    "",
    "Before",
    "",
    TRUSTED_LISTS_START,
    "",
    "Old table",
    "",
    TRUSTED_LISTS_END,
    "",
    "After",
    "",
  ].join("\n");
  const expected = [
    "# Readme",
    "",
    "Before",
    "",
    TRUSTED_LISTS_START,
    table,
    TRUSTED_LISTS_END,
    "",
    "After",
    "",
  ].join("\n");

  const updated = replaceTrustedListsTable(original, table);

  assert.equal(updated, expected);
  assert.equal(replaceTrustedListsTable(updated, table), updated);
});

test("replaceTrustedListsTable rejects missing markers", () => {
  assert.throws(
    () => replaceTrustedListsTable("# Readme\n", "table"),
    /trusted-lists:start/,
  );
});

test("summarizeTrustLists counts generator entries", async (t) => {
  const dir = await tempDir(t);
  const listsDir = path.join(dir, "trust-lists");
  await mkdir(listsDir, { recursive: true });

  await writeFile(
    path.join(listsDir, "list-a.pem"),
    [pemFor("one"), pemFor("two"), pemFor("one")].join("\n"),
  );
  await writeFile(path.join(listsDir, "list-b.pem"), pemFor("three"));

  const summaries = await summarizeTrustLists(
    [
      source("list-a", "List A"),
      source("list-b", "List B"),
    ],
    listsDir,
  );

  assert.deepEqual(summaries, [
    { filename: "list-a", description: "List A", entries: 2 },
    { filename: "list-b", description: "List B", entries: 1 },
  ]);
});

test("summarizeTrustLists rejects missing files", async (t) => {
  const dir = await tempDir(t);

  await assert.rejects(
    summarizeTrustLists([source("missing")], dir),
    /Missing trust list file: .*missing\.pem.*Run pnpm generate first/,
  );
});

test("updateReadme writes the table and is idempotent", async (t) => {
  const dir = await tempDir(t);
  const listsDir = path.join(dir, "trust-lists");
  const readmePath = path.join(dir, "README.md");
  await mkdir(listsDir, { recursive: true });
  await writeFile(path.join(listsDir, "list-a.pem"), pemFor("one"));
  await writeFile(
    readmePath,
    [
      "# Readme",
      "",
      TRUSTED_LISTS_START,
      TRUSTED_LISTS_END,
      "",
      "After",
      "",
    ].join("\n"),
  );

  const options = {
    readmePath,
    trustedListsDir: listsDir,
    sources: [source("list-a", "List A")],
  };

  const first = await updateReadme(options);

  assert.equal(first.readmePath, readmePath);
  assert.equal(first.changed, true);

  const content = await readFile(readmePath, "utf8");

  assert.match(content, /^# Readme\n/);
  assert.match(content, /\| `list-a` \| List A \| 1 \|/);
  assert.match(content, /\nAfter\n$/);

  const second = await updateReadme(options);

  assert.equal(second.changed, false);
  assert.equal(await readFile(readmePath, "utf8"), content);
});
