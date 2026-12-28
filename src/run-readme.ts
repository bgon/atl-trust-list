import path from "node:path";
import { parseArgs } from "node:util";
import { updateReadme } from "./readme.ts";

const HELP = `Usage: node src/run-readme.ts [options]

Update the Trusted lists table in README.md.

Options:
  --lists-dir <dir>   Directory containing trust list files
                      (default: trust-lists)
  --readme <file>     README file to update
                      (default: README.md in project root)
  -h, --help          Show this help
`;

const { values } = parseArgs({
  options: {
    "lists-dir": { type: "string" },
    readme: { type: "string" },
    help: { type: "boolean", short: "h", default: false },
  },
  allowPositionals: false,
});

if (values.help) {
  console.log(HELP);
  process.exit(0);
}

try {
  const result = await updateReadme({
    trustedListsDir: values["lists-dir"]
      ? path.resolve(values["lists-dir"])
      : undefined,
    readmePath: values.readme ? path.resolve(values.readme) : undefined,
  });

  if (result.changed) {
    console.log(`Updated ${result.readmePath}`);
  } else {
    console.log(`${result.readmePath} is up to date`);
  }
} catch (error) {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 1;
}
