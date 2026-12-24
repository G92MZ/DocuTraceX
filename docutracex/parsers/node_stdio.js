// Loaded before box-js in the analysis container (docutracex/isolation.py). Node gives a program it waits for pipes with
// names a container may not create, and tries for ever; with files in their place, or its own output, it works. Only the
// calls box-js makes.
"use strict";
const cp = require("child_process"), fs = require("fs"), os = require("os"), path = require("path");
const real = cp.spawnSync;
let n = 0;

cp.spawnSync = function (cmd, args, opts) {
  if (!Array.isArray(args)) { opts = args; args = []; }
  opts = Object.assign({}, opts);
  const base = path.join(os.tmpdir(), `dtx-stdio-${process.pid}-${n++}`);
  const files = [0, 1, 2].map((i) => `${base}.${i}`);
  fs.writeFileSync(files[0], opts.input === undefined || opts.input === null ? "" : opts.input);
  const fds = files.map((f, i) => fs.openSync(f, i ? "w" : "r"));
  delete opts.input;
  opts.stdio = fds;
  let r;
  try { r = real(cmd, args, opts); } finally { fds.forEach((d) => fs.closeSync(d)); }
  const text = opts.encoding && opts.encoding !== "buffer" ? opts.encoding : null;
  [r.stdout, r.stderr] = [1, 2].map((i) => fs.readFileSync(files[i], text));
  r.output = [null, r.stdout, r.stderr];
  files.forEach((f) => { try { fs.unlinkSync(f); } catch (e) { /* in use: it goes with the folder */ } });
  return r;
};
cp.execSync = function (cmd, opts) {
  const r = cp.spawnSync(cmd, [], Object.assign({}, opts, { shell: (opts && opts.shell) || true }));
  if (r.error) throw r.error;
  if (r.status !== 0) throw Object.assign(new Error(`Command failed: ${cmd}`), r);
  return r.stdout;
};
// The messages between the two only change the exit code.
cp.fork = (file, args, opts) => cp.spawn(process.execPath, [...process.execArgv, file, ...(args || [])], Object.assign({}, opts, { stdio: "inherit" }));
if (!process.send) process.send = () => true;
