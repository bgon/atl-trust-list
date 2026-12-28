import path from "node:path";
import { parseArgs } from "node:util";
import { checkCertificateValidity } from "./validity.ts";

const HELP = `Usage: node src/run-validity.ts [options]

Check PEM certificate validity and update the outside validity list with SHA-256
hashes of expired or not-yet-valid certificates.

Options:
  --lists-dir <dir>              Directory containing trust list files
                                 (default: trust-lists)
  --outside-validity-list <file> Outside validity list file to update
                                 (default: outside_validity_list.txt in project root)
  --now <iso-date>               Evaluate validity at this date instead of now
  -h, --help                     Show this help
`;

const { values } = parseArgs({
  options: {
    "lists-dir": { type: "string" },
    "outside-validity-list": { type: "string" },
    now: { type: "string" },
    help: { type: "boolean", short: "h", default: false },
  },
  allowPositionals: false,
});

if (values.help) {
  console.log(HELP);
  process.exit(0);
}

let now: Date | undefined;

if (values.now) {
  now = new Date(values.now);

  if (Number.isNaN(now.getTime())) {
    console.error(`Invalid date: ${values.now}`);
    process.exit(1);
  }
}

try {
  const result = await checkCertificateValidity({
    trustedListsDir: values["lists-dir"]
      ? path.resolve(values["lists-dir"])
      : undefined,
    outsideValidityListPath: values["outside-validity-list"]
      ? path.resolve(values["outside-validity-list"])
      : undefined,
    now,
  });

  const expired = result.invalid.filter(
    (entry) => entry.status === "expired",
  ).length;
  const notYetValid = result.invalid.length - expired;

  console.log(`Checked ${result.checked} certificates`);
  console.log(
    `Invalid: ${result.invalid.length} ` +
      `(${expired} expired, ${notYetValid} not yet valid)`,
  );

  if (result.added.length > 0) {
    console.log(
      `Added ${result.added.length} entries to ${result.outsideValidityListPath}`,
    );
  } else {
    console.log(
      `No new entries; ${result.outsideValidityListPath} is up to date`,
    );
  }
} catch (error) {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 1;
}
