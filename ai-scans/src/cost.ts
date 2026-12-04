import type { Price } from "./config.ts";
import type { Usage } from "./endpoint.ts";

// Dollars for one response's usage at the pinned prices, rounded to a billionth.
export function costOf(usage: Usage, price: Price): number {
  const dollars =
    (usage.inputTokens * price.inputPerMTok +
      usage.outputTokens * price.outputPerMTok +
      usage.cacheReadTokens * price.cacheReadPerMTok +
      usage.cacheWriteTokens * price.cacheWritePerMTok) /
    1_000_000;
  return round(dollars);
}

export const round = (n: number): number => Number(n.toFixed(9));

export function addUsage(a: Usage, b: Usage): Usage {
  return {
    inputTokens: a.inputTokens + b.inputTokens,
    outputTokens: a.outputTokens + b.outputTokens,
    cacheReadTokens: a.cacheReadTokens + b.cacheReadTokens,
    cacheWriteTokens: a.cacheWriteTokens + b.cacheWriteTokens,
  };
}
