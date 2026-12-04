import assert from "node:assert/strict";
import { networkInterfaces } from "node:os";
import { test } from "node:test";

import { runSandboxed } from "../src/sandbox.ts";
import { sandboxedTools, tempDir } from "./helpers.ts";

const tools = await sandboxedTools();
const skip = tools ? false : "bubblewrap or the pinned tools are unavailable";

// A probe program run inside the same sandbox the tools get: Node stands in for a tool that tries to phone home.
const PROBE = `
const os = require("node:os");
const dns = require("node:dns/promises");
const net = require("node:net");
const tryConnect = (host, port) => new Promise((ok) => {
  const s = net.connect({ host, port, timeout: 3000 });
  s.on("connect", () => { s.destroy(); ok("connected"); });
  s.on("error", (e) => ok(e.code));
  s.on("timeout", () => { s.destroy(); ok("timeout"); });
});
(async () => {
  const out = {
    interfaces: Object.keys(os.networkInterfaces()),
    env: Object.keys(process.env).sort(),
    dns: await dns.lookup("example.com").then(() => "resolved", (e) => e.code),
    tcp: await tryConnect("1.1.1.1", 443),
    hostGateway: await tryConnect("172.17.0.1", 15672),
  };
  console.log(JSON.stringify(out));
})();
`;

test("a tool subprocess in the sandbox has no network and an empty environment", { skip }, async () => {
  // Control: the host itself has a network interface besides loopback.
  assert.ok(Object.keys(networkInterfaces()).some((n) => n !== "lo"));

  const result = await runSandboxed({
    bwrap: tools!.bwrap,
    mounts: [
      ["/usr/lib", "/usr/lib"],
      [process.execPath, "/tools/node"],
      [tempDir(), "/src"],
    ],
    symlinks: [["usr/lib", "/lib"]],
    cwd: "/src",
    argv: ["/tools/node", "-e", PROBE],
    maxStdoutBytes: 65536,
    timeoutMs: 30_000,
  });
  assert.equal(result.status, 0, result.stderr);
  const seen = JSON.parse(result.stdout);
  assert.ok(
    seen.interfaces.every((n: string) => n === "lo"),
    JSON.stringify(seen.interfaces),
  );
  // bwrap sets PWD itself; nothing from the host environment gets in.
  assert.deepEqual(seen.env, ["HOME", "PWD"]);
  assert.notEqual(seen.dns, "resolved");
  assert.notEqual(seen.tcp, "connected");
  assert.notEqual(seen.hostGateway, "connected");
});
