// Validates a repository's playbooks with the paseo-playbooks plugin's own
// loader, the code behind its validate_playbooks tool. Run by
// scripts/validate-playbooks:
//
//   node validate.mjs <plugin checkout> <repository> <work directory>
//
// The work directory holds the node_modules of package-lock.json, beside this
// file, and the plugin checkout lies under it, so the loader's imports resolve
// there. The last line of output is a JSON object {"valid", "playbooks",
// "errors"}; the exit status is 0 only when valid is true.
//
// Unlike the live tool, which reads an isolated playbook from its fresh base
// branch, this judges the files of the repository it is given, and only those:
// a library of the user or the daemon that a later loader also reads is left out.
import { readdirSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";

const FOLDERS = [".paseo/plugins/playbooks", ".paseo/playbooks"];

const args = process.argv.slice(2);
if (args.length !== 3) {
  console.error("usage: validate.mjs <plugin checkout> <repository> <work directory>");
  process.exit(2);
}
const [plugin, repository, work] = args.map((arg) => path.resolve(arg));
const require = createRequire(path.join(work, "package.json"));

const bundle = path.join(work, "loader.cjs");
require("esbuild").buildSync({
  entryPoints: [path.join(plugin, "server/loader.ts")],
  bundle: true,
  platform: "node",
  format: "cjs",
  outfile: bundle,
  logLevel: "warning",
});
const { loadPlaybooks } = require(bundle);

// includeGlobal: later versions of the plugin also load the daemon's own
// playbook library unless told not to; earlier ones had no such option.
const options = { includeGlobal: false };
let loaded = await loadPlaybooks(repository, options);
// A profile is off until a project turns it on; here every one is judged.
const profiles = loaded.profiles.map((profile) => profile.id);
if (profiles.length > 0) loaded = await loadPlaybooks(repository, { ...options, activeProfiles: profiles });

const errors = [];
const seen = new Set(loaded.entries.map((entry) => entry.file));
let files = 0;
for (const folder of FOLDERS) {
  let names = [];
  try {
    names = readdirSync(path.join(repository, folder));
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  for (const name of names.filter((n) => /\.ya?ml$/.test(n))) {
    files++;
    if (!seen.has(`${folder}/${name}`)) errors.push(`${folder}/${name}: the loader did not load it`);
  }
}
if (files === 0) errors.push("no playbook files");
for (const entry of loaded.entries) {
  errors.push(...entry.errors);
  if (!entry.playbook && entry.errors.length === 0) errors.push(`${entry.file}: not a valid playbook`);
}
for (const profile of loaded.profiles) errors.push(...profile.errors.map((e) => `profile ${profile.id}: ${e}`));
// The project's manager of playbooks, `project_manager` in the pinned version
// and `sidekick` in earlier ones. A loader that reports on neither is one this
// script does not know, and nothing is then called valid.
const manager = loaded.project_manager ?? loaded.sidekick;
if (!manager) errors.push("the loader reports on neither project_manager nor sidekick: validate.mjs does not know this version of the plugin");
else if (manager.configured) errors.push(...manager.errors);

for (const note of loaded.diagnostics) console.log(`note: ${note}`);
for (const error of errors) console.log(`error: ${error}`);
console.log(JSON.stringify({ valid: errors.length === 0, playbooks: files, errors: errors.length }));
process.exitCode = errors.length === 0 ? 0 : 1;
