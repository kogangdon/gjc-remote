// A package that a release does not contain is looked up in every folder above it. On Windows an
// ordinary account can create C:\node_modules, so the release closes these names.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, sep } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { closedPackageNames, lookedUpPackages } from '../scripts/build-service-release.mjs';
import { closedPackageBytes } from '../src/service-production-closure.js';

test('literal lookups are found in every form that the packages of a release use', () => {
  for (const [text, expected] of [
    ["require('a')", ['a']],
    ['try{const b=require("b/lib/x.js")}catch{}', ['b']],
    ["import c from 'c'", ['c']],
    ["const x=1;import{d as e}from\"d\";export*from'e'", ['d', 'e']],
    ["import 'f'; import\"@scope/g/sub\"", ['f', '@scope/g']],
    ["await import('h'); import(/* webpackIgnore: true */ 'i')", ['h', 'i']],
    ['await import(`j`)', ['j']],
    ["__require('k'); nodeRequire(\"l\"); require_('m'); createRequire(import.meta.url)('n')", ['k', 'l', 'm', 'n']],
    ["require.resolve('o/package.json'); import.meta.resolve('p')", ['o', 'p']],
    // With a slash at the end this is no builtin module of Node.
    ["require('punycode/')", ['punycode']],
    ["require('fs'); import 'node:test'; import 'bun'; import 'bun:ffi'; require('./own'); require('../up'); require('/abs'); require('#inner')", []],
    ['require(name); require(`prefix-${name}`); required("text")', []],
  ]) assert.deepEqual([...lookedUpPackages(text)], expected, text);
});

test('a name is closed only if the release does not resolve it from the file that looks it up', async () => {
  const files = {
    'bot/src/bot.js': "require('Installed'); require('nested-only'); require('absent')",
    'node_modules/installed/package.json': '{}',
    'node_modules/outer/package.json': '{}',
    'node_modules/outer/index.mjs': "import 'nested-only'; import 'outer/self.js'",
    'node_modules/outer/node_modules/nested-only/package.json': '{}',
    'node_modules/outer/types.d.ts': "import 'types-only'",
    'node_modules/outer/README.md': "require('readme-only')",
    'node_modules/outer/con.js': "require('con'); require('.hidden'); require('trailing.')",
    'node_modules/outer/text.js': "require('node_modules/any'); require('@scope/node_modules')",
  };
  const names = await closedPackageNames({
    paths: Object.keys(files),
    dependencies: [['node_modules/outer', 'declared'], ['node_modules/outer', 'nested-only'], ['bot', 'ABSENT']],
    read: async (path) => Buffer.from(files[path]),
  });
  assert.deepEqual(names, ['absent', 'declared', 'nested-only']);
});

const repository = fileURLToPath(new URL('../../', import.meta.url)).replace(/[\\/]$/, '');
const put = (path, text) => { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, text); };
function installedPackages(from, names) {
  const find = (start, name) => {
    for (let at = start; ; at = dirname(at)) {
      const path = join(at, 'node_modules', name);
      if (existsSync(join(path, 'package.json'))) return path;
      if (at === repository || dirname(at) === at) return null;
    }
  };
  const found = new Set();
  const queue = names.map((name) => find(from, name));
  assert.equal(queue.includes(null), false, 'the real packages are installed');
  while (queue.length > 0) {
    const at = queue.pop();
    if (at === null || found.has(at)) continue;
    found.add(at);
    const { dependencies, peerDependencies } = JSON.parse(readFileSync(join(at, 'package.json'), 'utf8'));
    for (const name of Object.keys({ ...dependencies, ...peerDependencies })) queue.push(find(at, name));
  }
  return found;
}

// The release lies below a folder that stands for C:\, with packages in its node_modules.
function releaseBelowForeignPackages(t, from, packages, program) {
  const root = mkdtempSync(join(tmpdir(), 'gjc-closed-packages-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const name of ['bufferutil', 'utf-8-validate', 'zlib-sync', 'supports-color']) {
    put(join(root, 'node_modules', name, 'package.json'), JSON.stringify({ name, version: '9.0.0', main: 'index.js' }));
    put(join(root, 'node_modules', name, 'index.js'), `globalThis.outside.push(${JSON.stringify(name)});\nmodule.exports = { mask() {}, unmask() {} };\n`);
  }
  put(join(root, 'node_modules/outside-addon/package.json'), JSON.stringify({ name: 'outside-addon', version: '9.0.0', main: 'index.node' }));
  put(join(root, 'node_modules/outside-addon/index.node'), 'not an addon');
  const release = join(root, 'gjc-remote', 'releases', 'one');
  for (const at of installedPackages(join(repository, from), packages)) {
    cpSync(at, join(release, relative(repository, at)), {
      recursive: true, dereference: true, filter: (path) => !relative(at, path).split(sep).includes('node_modules'),
    });
  }
  const entry = join(release, from, 'entry.cjs');
  put(entry, `globalThis.outside = [];
const attempt = (act) => { try { return act(); } catch (error) { return error.code ?? error.name; } };
${program}
const addon = attempt(() => require('outside-addon'));
console.log(JSON.stringify({ outside: globalThis.outside, addon, ...extra }));
process.exit(0);
`);
  return {
    async close() {
      const paths = readdirSync(release, { recursive: true, withFileTypes: true }).filter((file) => file.isFile())
        .map((file) => relative(release, join(file.parentPath, file.name)).replaceAll('\\', '/'));
      const names = await closedPackageNames({ paths, dependencies: [], read: async (path) => readFileSync(join(release, path)) });
      for (const name of names) put(join(release, 'node_modules', name, 'package.json'), closedPackageBytes(name));
      return names;
    },
    run(command, args = []) {
      const result = spawnSync(command, [...args, entry], {
        cwd: release, encoding: 'utf8', timeout: 60_000, windowsHide: true,
        env: { ...process.env, NODE_PATH: '', NODE_OPTIONS: '', WS_NO_BUFFER_UTIL: '', FORCE_COLOR: undefined },
      });
      assert.equal(result.status, 0, result.stderr);
      return JSON.parse(result.stdout);
    },
  };
}

test('Node loads no package from above the release for the real packages of the bot', async (t) => {
  const release = releaseBelowForeignPackages(t, 'bot', ['ws', 'discord.js'], "require('ws'); require('discord.js'); const extra = {};");
  // Without the closed packages the foreign code runs. Otherwise this test would prove nothing.
  assert.deepEqual(release.run(process.execPath), { outside: ['bufferutil', 'zlib-sync'], addon: 'ERR_DLOPEN_FAILED' });
  const names = await release.close();
  for (const name of ['bufferutil', 'utf-8-validate', 'zlib-sync', 'outside-addon']) assert.ok(names.includes(name), name);
  assert.deepEqual(release.run(process.execPath), { outside: [], addon: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
});

const bun = process.env.BUN_BIN || 'bun';
// CI installs Bun, so there the test must not be left out silently.
const withoutBun = process.env.GITHUB_ACTIONS !== 'true' && spawnSync(bun, ['--version']).status !== 0 ? 'requires Bun' : false;
test('Bun loads no package from above the release and keeps its own modules', { skip: withoutBun }, async (t) => {
  const release = releaseBelowForeignPackages(t, 'daemon', ['debug'],
    "require('debug'); const extra = { own: attempt(() => typeof require('utf-8-validate')) };");
  assert.deepEqual(release.run(bun, ['--no-env-file']), { outside: ['supports-color'], addon: 'ERR_DLOPEN_FAILED', own: 'function' });
  const names = await release.close();
  for (const name of ['supports-color', 'utf-8-validate', 'outside-addon']) assert.ok(names.includes(name), name);
  assert.deepEqual(release.run(bun, ['--no-env-file']), { outside: [], addon: 'MODULE_NOT_FOUND', own: 'function' });
});
