import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export function findProjectRoot(
  start: string = path.dirname(fileURLToPath(import.meta.url)),
): string {
  let current = path.resolve(start);

  while (true) {
    if (existsSync(path.join(current, "package.json"))) {
      return current;
    }

    const parent = path.dirname(current);
    if (parent === current) {
      return path.resolve(start);
    }

    current = parent;
  }
}

export const projectRoot = findProjectRoot();
