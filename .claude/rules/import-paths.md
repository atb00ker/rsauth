---
paths:
  - "**/*.{ts,tsx,js,mjs}"
---

# Import Paths (TypeScript)

Never use `./` or `../` in imports or re-exports. Biome enforces this (`noRestrictedImports` in `biome.json`).

**Cross-package**: use the published name `@rsauth/<package>` (for example `@rsauth/contracts`).

**Within-package**: use the package's subpath imports from the `imports` field of its `package.json`: `#generated/*` in `@rsauth/contracts`, `#pkg/*` in `@rsauth/vault`.

```typescript
// BAD
import type { UserResponse } from "./generated/UserResponse";
import type { InitInput } from "../pkg/rsauth_vault_wasm.js";

// GOOD
import type { UserResponse } from "#generated/UserResponse";
import type { InitInput } from "#pkg/rsauth_vault_wasm.js";
```

New subpaths go in the package's `package.json` `imports` field. Does not apply to `package.json` exports, `node_modules`, or `packages/contracts/ts/generated/` (ts-rs writes those files with relative imports and Biome ignores the folder).

Rust has its own rule: `rust-imports`.

## No Inline Import Type Queries

Do not use TypeScript import type queries (`import("module").Type` or `typeof import("module")`) in type positions. Import types at the top of the file instead. Indexed access on imported types (for example `UserResponse["role"]`) is fine.

```typescript
// BAD
type Props = {
  user: import("@rsauth/contracts").UserResponse;
};

// GOOD
import type { UserResponse } from "@rsauth/contracts";

type Props = {
  user: UserResponse;
};
```
