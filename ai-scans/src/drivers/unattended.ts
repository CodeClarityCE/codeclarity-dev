import type { CheckpointDriver } from "../driver.ts";

// Passes every checkpoint without changing anything.
export function unattendedDriver(): CheckpointDriver {
  return {
    name: "unattended",
    async checkpoint(cp) {
      return { kind: cp.kind, rejected: [] };
    },
  };
}
