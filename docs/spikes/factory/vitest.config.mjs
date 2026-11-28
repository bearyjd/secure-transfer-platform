// Spike T-200: runs harness.test.ts against an installed paseo-playbooks
// plugin checkout. See docs/spikes/factory.md for how to run it.
// A plain object, not defineConfig: vitest is not installed next to this file.
import path from "node:path";

const checkout = process.env.PLUGIN_CHECKOUT;
const nodeModules = process.env.SPIKE_NODE_MODULES;
if (!checkout || !nodeModules) {
  throw new Error("set PLUGIN_CHECKOUT (paseo-playbooks checkout) and SPIKE_NODE_MODULES (a node_modules holding zod 4)");
}

export default {
  root: path.dirname(new URL(import.meta.url).pathname),
  resolve: { alias: { zod: path.join(nodeModules, "zod") } },
  server: { fs: { strict: false } },
  test: {
    include: ["harness.test.ts"],
    setupFiles: [path.join(checkout, "test/legacy-workspace-lookup.ts")],
    env: { PLAYBOOKS_EVENT_PARITY: "throw" },
    testTimeout: 60_000,
  },
};
