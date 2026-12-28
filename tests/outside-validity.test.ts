import assert from "node:assert/strict";
import test from "node:test";
import {
  formatOutsideValidityDate,
  formatOutsideValidityEntry,
  mergeOutsideValidityEntries,
  readOutsideValidityHashes,
} from "../src/outside-validity.ts";
import type { OutsideValidityEntry } from "../src/types.ts";

const expiredHash = "A".repeat(64);
const existingHash = "B".repeat(64);
const futureHash = "C".repeat(64);

test("formatOutsideValidityEntry writes a date-only comment and hash", () => {
  const entry: OutsideValidityEntry = {
    sha256: expiredHash,
    commonName: 'Expired "Test" CA',
    status: "expired",
    date: new Date("2021-01-01T23:59:59.000Z"),
  };

  assert.equal(formatOutsideValidityDate(entry.date), "2021-01-01");
  assert.equal(
    formatOutsideValidityEntry(entry),
    '# "Expired \\"Test\\" CA", expired 2021-01-01\n' + expiredHash,
  );
});

test("formatOutsideValidityEntry labels future certificates as not yet valid", () => {
  const entry: OutsideValidityEntry = {
    sha256: futureHash,
    commonName: "Future Test CA",
    status: "not-yet-valid",
    date: new Date("2030-01-01T00:00:00.000Z"),
  };

  assert.equal(
    formatOutsideValidityEntry(entry),
    '# "Future Test CA", not yet valid 2030-01-01\n' + futureHash,
  );
});

test("readOutsideValidityHashes ignores comments and normalizes case", () => {
  const content = [
    `# "${"A".repeat(64)}"`,
    `  ${existingHash.toLowerCase()}  `,
    "",
  ].join("\n");

  assert.deepEqual(readOutsideValidityHashes(content), new Set([existingHash]));
});

test("mergeOutsideValidityEntries appends only new hashes and preserves existing content", () => {
  const existing = `# Manual entry\n${existingHash}\n`;
  const entries: OutsideValidityEntry[] = [
    {
      sha256: existingHash,
      commonName: "Existing CA",
      status: "expired",
      date: new Date("2021-01-01T00:00:00.000Z"),
    },
    {
      sha256: futureHash,
      commonName: "Future Test CA",
      status: "not-yet-valid",
      date: new Date("2030-01-01T00:00:00.000Z"),
    },
  ];

  const merged = mergeOutsideValidityEntries(existing, entries);

  assert.deepEqual(merged.added, [entries[1]]);
  assert.equal(
    merged.content,
    `# Manual entry\n${existingHash}\n\n` +
      `# "Future Test CA", not yet valid 2030-01-01\n${futureHash}\n`,
  );
});

test("mergeOutsideValidityEntries is idempotent", () => {
  const entries: OutsideValidityEntry[] = [
    {
      sha256: expiredHash,
      commonName: "Expired Test CA",
      status: "expired",
      date: new Date("2021-01-01T00:00:00.000Z"),
    },
  ];

  const first = mergeOutsideValidityEntries("", entries);
  const second = mergeOutsideValidityEntries(first.content, entries);

  assert.equal(first.added.length, 1);
  assert.equal(second.added.length, 0);
  assert.equal(second.content, first.content);
});
