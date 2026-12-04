import type { Checkpoint, CheckpointDecision, CheckpointDriver } from "../driver.ts";

// Test driver: answers checkpoints in order from a script and remembers what it saw.
export function scriptedDriver(
  script: Array<(cp: Checkpoint) => CheckpointDecision>,
): CheckpointDriver & { seen: Checkpoint[] } {
  const seen: Checkpoint[] = [];
  return {
    name: "scripted",
    seen,
    async checkpoint(cp) {
      seen.push(structuredClone(cp));
      const step = script[seen.length - 1];
      if (!step) throw new Error(`scripted driver has no answer for checkpoint ${seen.length} (${cp.kind})`);
      return step(cp);
    },
  };
}
