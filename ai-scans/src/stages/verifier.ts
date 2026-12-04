// The verifier seam. Iteration asks it about each new finding; an accepted one stops the hypothesis.
// Until the real verifier exists (#483), the stub accepts nothing, so only the other stop rules fire.

import type { Finding } from "../findings.ts";
import type { Hypothesis } from "./iteration.ts";

export interface Verdict {
  findingId: string;
  accepted: boolean;
  reason: string;
}

export interface Verifier {
  name: string;
  verdict(hypothesis: Hypothesis, finding: Finding): Promise<Verdict>;
}

export function stubVerifier(): Verifier {
  return {
    name: "stub",
    async verdict(_hypothesis, finding) {
      return {
        findingId: finding.id,
        accepted: false,
        reason: "stub verifier: no verdict until the verifier is built",
      };
    },
  };
}
