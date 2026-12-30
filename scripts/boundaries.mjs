#!/usr/bin/env node
/**
 * Checks crate dependency boundaries declared in boundaries.config.mjs against
 * `cargo metadata`. Exits non-zero for a dependency that is not listed, and for a crate without a list.
 *
 * Usage: node scripts/boundaries.mjs   (or `pnpm boundaries`)
 */

import { execFileSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const { default: config } = await import(
  pathToFileURL(resolve(ROOT, "boundaries.config.mjs")).href
);

const metadata = JSON.parse(
  execFileSync("cargo", ["metadata", "--format-version", "1", "--no-deps"], {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  })
);

/** Direct normal and build dependencies per workspace crate. */
const dependencies = new Map(
  metadata.packages.map((pkg) => [
    pkg.name,
    new Set(pkg.dependencies.filter((dep) => dep.kind !== "dev").map((dep) => dep.name)),
  ])
);

const problems = [];

for (const name of Object.keys(config)) {
  if (!dependencies.has(name)) {
    problems.push(`boundaries.rule.unknown-crate: no workspace crate "${name}"`);
  }
}
for (const [name, deps] of dependencies) {
  const rule = config[name];
  if (!rule) {
    problems.push(`boundaries.crate.without-rule: add "${name}" to boundaries.config.mjs`);
    continue;
  }
  for (const target of deps) {
    if (!rule.only.includes(target)) {
      problems.push(`boundaries.dependency.forbidden: ${name} -> ${target}\n  ${rule.comment}`);
    }
  }
}

if (problems.length > 0) {
  console.error(`${problems.join("\n")}\n\nx ${problems.length} boundary violation(s)`);
  process.exit(1);
}
console.log(`✔ no boundary violations (${dependencies.size} crates)`);
