import path from "node:path";
import { parseArgs } from "node:util";
import { generateTrustLists } from "./generate.ts";
import type { OutputFormat } from "./types.ts";

const HELP = `Usage: node src/run.ts [options]

Generate the Aggregated Trust List (ATL) and PEM certificate bundles from the
configured trust lists.

Options:
  --format <json|txt|both>  Output format (default: both)
  --output <dir>            Output directory (default: project root)
  --lists-dir <dir>         Directory containing trust list files
                            (default: trust-lists)
  --no-download             Use existing trust list files without downloading
  -h, --help                Show this help
`;

function isOutputFormat(value: string): value is OutputFormat {
  return value === "json" || value === "txt" || value === "both";
}

const { values } = parseArgs({
  options: {
    format: { type: "string", default: "both" },
    output: { type: "string" },
    "lists-dir": { type: "string" },
    "no-download": { type: "boolean", default: false },
    help: { type: "boolean", short: "h", default: false },
  },
  allowPositionals: false,
});

if (values.help) {
  console.log(HELP);
  process.exit(0);
}

const format = values.format ?? "both";

if (!isOutputFormat(format)) {
  console.error(`Invalid format: ${format}`);
  console.error("Expected one of: json, txt, both");
  process.exit(1);
}

try {
  const result = await generateTrustLists({
    format,
    outputDir: values.output ? path.resolve(values.output) : undefined,
    trustedListsDir: values["lists-dir"]
      ? path.resolve(values["lists-dir"])
      : undefined,
    download: !values["no-download"],
  });

  if (result.jsonPath) {
    console.log(`Saved JSON: ${result.jsonPath}`);
  }

  if (result.allowedHashesPath) {
    console.log(`Saved allowed hashes: ${result.allowedHashesPath}`);
  }

  console.log(`Saved manifest anchors: ${result.manifestAnchorsPath}`);
  console.log(`Saved TSA anchors: ${result.tsaAnchorsPath}`);
  console.log(`Saved bundle anchors: ${result.bundleAnchorsPath}`);
  console.log(`Saved allowed list: ${result.allowedListPath}`);
} catch (error) {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 1;
}
