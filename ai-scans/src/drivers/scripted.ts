import type { Checkpoint, CheckpointDecision, CheckpointDriver } from "../driver.ts";

type Step = (cp: Checkpoint) => CheckpointDecision;

// Test driver: answers checkpoints from a script (in order, or one function for all) and remembers what it saw.
export function scriptedDriver(script: Step[] | Step): CheckpointDriver & { seen: Checkpoint[] } {
  const seen: Checkpoint[] = [];
  return {
    name: "scripted",
    seen,
    async checkpoint(cp) {
      seen.push(structuredClone(cp));
      const step = typeof script === "function" ? script : script[seen.length - 1];
      if (!step) throw new Error(`scripted driver has no answer for checkpoint ${seen.length} (${cp.kind})`);
      return step(cp);
    },
  };
}
