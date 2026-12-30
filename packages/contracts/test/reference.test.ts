import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { authRoutes } from "@rsauth/contracts";

/** The paths in the first column of the route table of `docs/reference.md`. */
function documented(): Set<string> {
  const reference = readFileSync(new URL("../../../docs/reference.md", import.meta.url), "utf8");
  const table = reference.split("## HTTP API (axum Adapter)")[1]?.split("\n## ")[0] ?? "";
  const cells = table
    .split("\n")
    .flatMap((line) => (line.startsWith("| `") ? [line.split("|")[1]] : []));
  return new Set(cells.join(" ").match(/\/(?:auth|admin)\/[^`\s]*/g));
}

test("the reference lists every route of authRoutes, and no other", () => {
  const routes = Object.values(authRoutes).map((route) =>
    // The ids are placeholders, which `encodeURIComponent` leaves encoded.
    typeof route === "string" ? route : decodeURIComponent(route("{id}"))
  );
  assert.deepEqual([...documented()].sort(), [...new Set(routes)].sort());
});
