import type { VaultErrorName } from "#vault";

/** A thrown error with a `VaultErrorName`, as the module throws them. */
export function failure(name: VaultErrorName, message: string): Error {
  const error = new Error(message);
  error.name = name;
  return error;
}
