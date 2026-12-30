import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { authRoutes } from "@rsauth/contracts";

/** The first cell of each row of the route table of `docs/reference.md`. */
function cells(): string[] {
  const reference = readFileSync(new URL("../../../docs/reference.md", import.meta.url), "utf8");
  const table = reference.split("## HTTP API (axum Adapter)")[1]?.split("\n## ")[0] ?? "";
  return table
    .split("\n")
    .flatMap((line) => (line.startsWith("| `") ? [line.split("|")[1] ?? ""] : []));
}

/** The `METHOD /path` operations of one cell, which names a method once for several paths. */
function operationsOf(cell: string): string[] {
  let methods: string[] = [];
  let path = "";
  return [...cell.matchAll(/`([^`]+)`/g)].flatMap(([, code = ""]) => {
    const [first = "", second] = code.split(" ");
    if (!first.startsWith("/")) methods = second ? [first] : [...methods, first];
    const named = first.startsWith("/") ? first : second;
    if (!named) return [];
    path = resolve(path, named);
    return methods.map((method) => `${method} ${path}`);
  });
}

/** `/confirm` after a path stands for its sibling. */
function resolve(previous: string, named: string): string {
  return /^\/(auth|admin)\//.test(named) ? named : previous.replace(/\/[^/]*$/, named);
}

function operations(): string[] {
  return cells().flatMap(operationsOf);
}

test("the reference lists every route of authRoutes, and no other", () => {
  const routes = Object.values(authRoutes).map((route) =>
    // The ids are placeholders, which `encodeURIComponent` leaves encoded.
    typeof route === "string" ? route : decodeURIComponent(route("{id}"))
  );
  const documented = new Set(operations().map((operation) => operation.split(" ")[1]));
  assert.deepEqual([...documented].sort(), [...new Set(routes)].sort());
});

test("the reference lists each route once", () => {
  const listed = operations();
  const repeated = listed.filter((operation, index) => listed.indexOf(operation) !== index);
  assert.deepEqual(repeated, []);
});
