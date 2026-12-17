import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import {
  closeLinuxFirstInstallCandidate,
  installLinuxCandidateInternal,
  verifyLinuxFirstInstallCandidate,
} from '../src/service-linux-install-candidate.js';

const verifier = new URL('../src/service-linux-install-candidate.js', import.meta.url);
const fixture = fileURLToPath(new URL('../package.json', import.meta.url));
const input = {kind:'offline',applicationManifestPath:fixture,applicationSignaturePath:fixture,applicationArchivePath:fixture};

test('a malformed application manifest is not a valid first-install candidate', async () => {
  await assert.rejects(verifyLinuxFirstInstallCandidate(input),{code:'SERVICE_SCOPE_MISMATCH', writes:0, ambiguous:false});
});

test('a canceled first-install verification neither opens inputs nor reports a signature failure', async () => {
  const aborted = new AbortController(); aborted.abort();
  await assert.rejects(verifyLinuxFirstInstallCandidate(null,aborted.signal),{code:'SERVICE_ABORTED', writes:0, ambiguous:false});
});

test('only the retained candidate identity can consume or retire the pinned descriptor', async () => {
  const forged = Object.freeze({
    get manifest() { assert.fail('must not inspect an unbranded manifest'); },
    get inspection() { assert.fail('must not inspect unbranded expectations'); },
    close() { assert.fail('must not delegate retirement'); },
  });
  const refused = { code: 'SERVICE_SCOPE_MISMATCH', writes: 0, ambiguous: false };
  await assert.rejects(installLinuxCandidateInternal(forged, {}, { deliver: assert.fail }), refused);
  await assert.rejects(closeLinuxFirstInstallCandidate(forged), refused);
});

test('a read-only deployment metadata close failure is never normalized to a clean signature rejection', () => {
  // Private child changes only its own fs bindings. It really closes the one
  // input descriptor before simulating an uncertain terminal close response.
  const body = `import fs from 'node:fs'; import {syncBuiltinESMExports} from 'node:module'; import assert from 'node:assert/strict';
    const original = fs.closeSync; let attempts = 0;
    const {verifyLinuxFirstInstallCandidate} = await import(${JSON.stringify(verifier.href)});
    fs.closeSync = fd => { original(fd); attempts++; throw new Error('private close diagnostic'); };
    syncBuiltinESMExports();
    try {await assert.rejects(verifyLinuxFirstInstallCandidate(${JSON.stringify(input)}),e=>e.code==='SERVICE_IO_FAILED' && e.writes===0 && e.ambiguous===true && !e.message.includes('diagnostic'));assert.equal(attempts,1);}
    finally {fs.closeSync=original;syncBuiltinESMExports();}`;
  const run=spawnSync(process.execPath,['--input-type=module','-e',body],{encoding:'utf8',timeout:10000});
  assert.ifError(run.error); assert.equal(run.status,0,run.stderr);
});
