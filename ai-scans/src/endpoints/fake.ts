// Scripted fake endpoint for tests: replies come from a script, never a real model.

import type { ContentBlock, ModelEndpoint, ModelRequest, Usage } from "../endpoint.ts";
import { emptyUsage } from "../endpoint.ts";

export interface FakeReply {
  content: ContentBlock[];
  stopReason?: string;
  usage?: Partial<Usage>;
  model?: string;
  status?: number;
}

export interface ScriptedEndpointOptions {
  replies: FakeReply[] | ((request: ModelRequest, index: number) => FakeReply);
  // Sent as a bearer token so tests can check the scan record never holds it.
  secret?: string;
}

let toolUseCounter = 0;
export function toolUse(name: string, input: unknown): ContentBlock {
  toolUseCounter += 1;
  return { type: "tool_use", id: `toolu_fake_${toolUseCounter}`, name, input };
}

export function text(value: string): ContentBlock {
  return { type: "text", text: value };
}

export function scriptedEndpoint(options: ScriptedEndpointOptions): ModelEndpoint & { requests: ModelRequest[] } {
  const secret = options.secret ?? "fake-secret-token-0123456789";
  const requests: ModelRequest[] = [];
  return {
    settings: { provider: "fake", model: "fake-model", fallback: "off" },
    secrets: [secret],
    requests,
    async send(request) {
      const index = requests.length;
      requests.push(structuredClone(request));
      const reply = typeof options.replies === "function" ? options.replies(request, index) : options.replies[index];
      if (!reply) throw new Error(`scripted endpoint has no reply for request ${index + 1}`);
      const usage = { ...emptyUsage(), ...reply.usage };
      const responseId = `fake-msg-${index + 1}`;
      const servingModel = reply.model ?? "fake-model";
      const status = reply.status ?? 200;
      return {
        request: {
          url: "https://fake.invalid/v1/messages",
          method: "POST",
          headers: { authorization: `Bearer ${secret}`, "content-type": "application/json" },
          body: request,
        },
        response: {
          status,
          headers: { "content-type": "application/json" },
          body: {
            id: responseId,
            model: servingModel,
            stop_reason: reply.stopReason ?? "end_turn",
            content: reply.content,
            usage,
          },
        },
        responseId,
        servingModel,
        stopReason: status === 200 ? (reply.stopReason ?? "end_turn") : "error",
        content: reply.content,
        usage,
        latencyMs: 1,
      };
    },
  };
}
