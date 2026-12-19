import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import {
  closeSync as closeSyncReal, constants, existsSync, fsyncSync as fsyncSyncReal, mkdirSync, mkdtempSync, openSync as openSyncReal,
  readdirSync, readFileSync, rmSync, unlinkSync as unlinkSyncReal, writeFileSync, writeSync as writeSyncReal,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { crc32, deflateRawSync } from 'node:zlib';
import {
  SHAWL_UPSTREAM,
  shawlDeploymentManifestFingerprint,
  validateShawlDeploymentManifest,
} from '@gjc-remote/shared/deployment-envelope';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { verifyDeploymentProvenance } from '../src/deployment-provenance.js';
import {
  buildShawlManifestFiles,
  inspectShawlPe,
  parseArguments,
  parseVersionOutput,
  readShawlZip,
  verifyWrittenOutputs,
  writeExclusiveOutputs,
  writeVerifiedOutputs,
} from '../scripts/build-shawl-deployment-manifest.mjs';

// Windows-side and synthetic: archives and PE images are built in this file, no
// real shawl binary, no network, nothing is executed except the CLI under test
// and OpenSSL for the throwaway signing key.

const script = fileURLToPath(new URL('../scripts/build-shawl-deployment-manifest.mjs', import.meta.url));
const signer = fileURLToPath(new URL('../scripts/sign-deployment-manifest.mjs', import.meta.url));
const openssl = process.platform === 'win32' ? 'openssl.exe' : 'openssl';
const ZIP_NAME = `shawl-${SHAWL_UPSTREAM.tag}-win64.zip`;
const VERSION_TEXT = `shawl ${SHAWL_UPSTREAM.version}`;
const MANIFEST_NAME = 'gjc-remote-shawl-win32-x64.manifest.json';
const EXECUTABLE_NAME = 'gjc-remote-shawl-win32-x64.exe';
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

// ------------------------------------------------------------ PE fixture

function makePe({ machine = 0x8664, magic = 0x20b, directories = 16, certAddress = 0, certSize = 0, sections = 1 } = {}) {
  const peOffset = 0x80;
  const optionalSize = 112 + directories * 8;
  const image = Buffer.alloc(peOffset + 24 + optionalSize + sections * 40 + 0x40, 0x90);
  image.fill(0, 0, peOffset);
  image.write('MZ', 0, 'latin1');
  image.writeUInt32LE(peOffset, 0x3c);
  image.write('PE\0\0', peOffset, 'latin1');
  image.writeUInt16LE(machine, peOffset + 4);
  image.writeUInt16LE(sections, peOffset + 6);
  image.writeUInt16LE(optionalSize, peOffset + 20);
  const optional = peOffset + 24;
  image.fill(0, optional, optional + optionalSize);
  image.writeUInt16LE(magic, optional);
  image.writeUInt32LE(directories, optional + 108);
  if (directories > 4) {
    image.writeUInt32LE(certAddress, optional + 112 + 32);
    image.writeUInt32LE(certSize, optional + 112 + 36);
  }
  return image;
}

// ------------------------------------------------------------ ZIP fixture

function makeZip(entries, { prefix = Buffer.alloc(0), gap = Buffer.alloc(0), eocd = {} } = {}) {
  const parts = [prefix];
  let offset = prefix.length;
  const meta = [];
  for (const entry of entries) {
    const data = entry.data ?? Buffer.alloc(0);
    const method = entry.method ?? 0;
    const body = Buffer.concat([method === 8 ? deflateRawSync(data) : data, entry.junk ?? Buffer.alloc(0)]);
    const flags = entry.flags ?? 0;
    const crc = entry.crc ?? crc32(data) >>> 0;
    const usize = entry.usize ?? data.length;
    const csize = entry.csize ?? body.length;
    const name = Buffer.from(entry.name, 'latin1');
    const localExtra = entry.localExtra ?? Buffer.alloc(0);
    const descriptor = (flags & 8) !== 0;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(flags, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(entry.localCrc ?? (descriptor ? 0 : crc), 14);
    local.writeUInt32LE(entry.localCompressed ?? (descriptor ? 0 : csize), 18);
    local.writeUInt32LE(entry.localSize ?? (descriptor ? 0 : usize), 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(localExtra.length, 28);
    // The optional descriptor signature is written unless the entry says otherwise.
    const signature = entry.descriptorSignature !== false;
    const tail = Buffer.alloc(descriptor ? (signature ? 16 : 12) : 0);
    if (descriptor) {
      let at = 0;
      if (signature) { tail.writeUInt32LE(0x08074b50, 0); at = 4; }
      tail.writeUInt32LE(entry.descriptorCrc ?? crc, at);
      tail.writeUInt32LE(entry.descriptorCompressed ?? csize, at + 4);
      tail.writeUInt32LE(entry.descriptorSize ?? usize, at + 8);
    }
    meta.push({ entry, localOffset: offset, name, flags, method, crc, csize, usize });
    const record = Buffer.concat([local, name, localExtra, body, tail]);
    parts.push(record);
    offset += record.length;
  }
  parts.push(gap);
  offset += gap.length;
  const directoryOffset = offset;
  const central = meta.map((item) => {
    const extra = item.entry.extra ?? Buffer.alloc(0);
    const header = Buffer.alloc(46);
    header.writeUInt32LE(0x02014b50, 0);
    header.writeUInt16LE(item.entry.madeBy ?? 0x031e, 4);
    header.writeUInt16LE(20, 6);
    header.writeUInt16LE(item.flags, 8);
    header.writeUInt16LE(item.method, 10);
    header.writeUInt32LE(item.crc, 16);
    header.writeUInt32LE(item.csize, 20);
    header.writeUInt32LE(item.usize, 24);
    header.writeUInt16LE(item.name.length, 28);
    header.writeUInt16LE(extra.length, 30);
    header.writeUInt16LE(item.entry.comment ?? 0, 32);
    header.writeUInt16LE(item.entry.disk ?? 0, 34);
    header.writeUInt32LE(item.entry.attributes ?? ((0o100644 << 16) >>> 0), 38);
    header.writeUInt32LE(item.localOffset, 42);
    return Buffer.concat([header, item.name, extra]);
  });
  const directory = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(eocd.disk ?? 0, 4);
  end.writeUInt16LE(eocd.directoryDisk ?? 0, 6);
  end.writeUInt16LE(eocd.countHere ?? entries.length, 8);
  end.writeUInt16LE(eocd.count ?? entries.length, 10);
  end.writeUInt32LE(eocd.directoryBytes ?? directory.length, 12);
  end.writeUInt32LE(eocd.directoryOffset ?? directoryOffset, 16);
  end.writeUInt16LE(eocd.comment ?? 0, 20);
  const bytes = Buffer.concat([...parts, directory, end]);
  return { bytes, meta, directoryOffset, directoryLength: directory.length };
}

const pe = makePe();
const exe = (extra = {}) => ({ name: 'shawl.exe', data: pe, ...extra });

function accepted(entries = [exe()], options) {
  return makeZip(entries, options).bytes;
}

function inputs(zipBytes, over = {}) {
  return {
    zipBytes,
    zipName: ZIP_NAME,
    zipSha256: sha256(zipBytes),
    assetId: 410957225,
    versionOutputBytes: Buffer.from(`${VERSION_TEXT}\r\n`),
    keyId: 'shawl-test',
    releaseSequence: 7,
    projectTag: 'v0.3.1',
    ...over,
  };
}

function refuses(fn, code, writes = 0) {
  assert.throws(fn, (error) => {
    assert.equal(error.code, code);
    assert.equal(error.writes, writes);
    return true;
  });
}

const zipRefusal = (bytes, code) => refuses(() => readShawlZip(bytes), code);

// ------------------------------------------------------------ CLI fixture

function workspace() {
  const root = mkdtempSync(join(tmpdir(), 'gjc-shawl-build-'));
  const out = join(root, 'out');
  mkdirSync(out);
  return { root, out };
}

function cliArgs(root, out, over = {}) {
  const base = {
    '--zip': join(root, ZIP_NAME),
    '--zip-sha256': null,
    '--asset-id': '410957225',
    '--version-output': join(root, 'version.txt'),
    '--key-id': 'shawl-test',
    '--release-sequence': '7',
    '--project-tag': 'v0.3.1',
    '--output-directory': out,
    ...over,
  };
  return Object.entries(base).flat();
}

function stage(root, zipBytes, version = `${VERSION_TEXT}\n`) {
  writeFileSync(join(root, ZIP_NAME), zipBytes);
  writeFileSync(join(root, 'version.txt'), version);
  return sha256(zipBytes);
}

function runCli(args) {
  return spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', windowsHide: true });
}

function cliRefusal(result, code, writes = 0) {
  assert.notEqual(result.status, 0);
  assert.equal(result.stdout, '');
  const refusal = JSON.parse(result.stderr);
  assert.deepEqual(refusal, { schemaVersion: 1, kind: 'shawl-manifest-build-refusal', code, writes });
}

// ------------------------------------------------------------ accepted path

for (const [label, method] of [['stored', 0], ['deflated', 8]]) {
  test(`${label} archive yields a manifest equal to the inputs and computed digests`, () => {
    const zip = accepted([exe({ method })]);
    const built = buildShawlManifestFiles(inputs(zip));
    validateShawlDeploymentManifest(built.manifest);
    assert.deepEqual(built.manifest, {
      schemaVersion: 1,
      kind: 'shawl-deployment-manifest',
      signingKeyId: 'shawl-test',
      releaseSequence: 7,
      target: { platform: 'win32', architecture: 'x64' },
      upstream: {
        repository: SHAWL_UPSTREAM.repository,
        tag: SHAWL_UPSTREAM.tag,
        commit: SHAWL_UPSTREAM.commit,
        assetId: 410957225,
        assetName: ZIP_NAME,
        zipSha256: sha256(zip),
      },
      executable: {
        name: 'shawl.exe',
        byteLength: pe.length,
        sha256: sha256(pe),
        version: SHAWL_UPSTREAM.version,
        versionOutput: VERSION_TEXT,
        authenticode: 'unsigned',
      },
      projectAsset: { repository: 'kogangdon/gjc-remote', tag: 'v0.3.1', name: EXECUTABLE_NAME },
      manifestFingerprint: shawlDeploymentManifestFingerprint(built.manifest),
    });
    assert.deepEqual(built.manifestBytes, canonicalJsonBytes(built.manifest));
    assert.deepEqual(built.executableBytes, pe);
  });
}

test('CLI writes exactly the two outputs, prints the full receipt, and the signed manifest passes the verifier', () => {
  const { root, out } = workspace();
  try {
    const zip = accepted([exe({ method: 8, flags: 8 })]);
    const digest = stage(root, zip);
    const run = runCli(cliArgs(root, out, { '--zip-sha256': digest }));
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.stderr, '');
    assert.deepEqual(readdirSync(out).sort(), [EXECUTABLE_NAME, MANIFEST_NAME]);
    const manifestBytes = readFileSync(join(out, MANIFEST_NAME));
    assert.deepEqual(readFileSync(join(out, EXECUTABLE_NAME)), pe);
    const manifest = JSON.parse(manifestBytes);
    assert.deepEqual(manifestBytes, canonicalJsonBytes(manifest));
    validateShawlDeploymentManifest(manifest);
    assert.equal(run.stdout.endsWith('\n'), true);
    const receipt = JSON.parse(run.stdout);
    assert.deepEqual(Buffer.from(run.stdout.slice(0, -1)), canonicalJsonBytes(receipt));
    assert.deepEqual(receipt, {
      schemaVersion: 1,
      kind: 'shawl-manifest-build-receipt',
      archive: { name: ZIP_NAME, byteLength: zip.length, sha256: digest },
      assetId: 410957225,
      entries: [
        { name: 'shawl.exe', byteLength: pe.length, crc32: (crc32(pe) >>> 0).toString(16).padStart(8, '0') },
      ],
      executable: { name: 'shawl.exe', byteLength: pe.length, sha256: sha256(pe) },
      pe: { machine: '0x8664', certificateTable: { address: 0, size: 0 }, authenticode: 'unsigned' },
      versionOutput: VERSION_TEXT,
      versionOutputSource: 'operator-supplied',
      operatorSupplied: {
        zipSha256: digest,
        assetId: 410957225,
        versionOutput: VERSION_TEXT,
        signingKeyId: 'shawl-test',
        releaseSequence: 7,
        projectTag: 'v0.3.1',
      },
      manifestFingerprint: manifest.manifestFingerprint,
      outputs: { manifest: MANIFEST_NAME, executable: EXECUTABLE_NAME },
      executed: false,
      signed: false,
      writes: 2,
    });

    // Sign with a throwaway key through the real signer, verify with explicit test trust.
    const key = generateKeyPairSync('ed25519');
    const keyPath = join(root, 'key.pem');
    const signaturePath = join(root, 'manifest.sig');
    writeFileSync(keyPath, key.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    const signed = spawnSync(process.execPath, [signer, '--purpose', 'shawl', '--manifest', join(out, MANIFEST_NAME),
      '--key', keyPath, '--key-id', 'shawl-test', '--output', signaturePath, '--openssl', openssl], { encoding: 'utf8', windowsHide: true });
    assert.equal(signed.status, 0, signed.stderr);
    const trust = (id, pair) => Buffer.from(JSON.stringify({
      version: 1, keys: [{ keyId: id, algorithm: 'ed25519', publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' }) }],
    }));
    const result = verifyDeploymentProvenance({
      applicationTrustBytes: trust('application-test', generateKeyPairSync('ed25519')),
      shawlTrustBytes: trust('shawl-test', key),
      nativeTrustBytes: trust('native-test', generateKeyPairSync('ed25519')),
      purpose: 'shawl',
      platform: 'win32',
      architecture: 'x64',
      manifestBytes,
      signatureBytes: readFileSync(signaturePath),
    });
    assert.equal(result.signingKeyId, 'shawl-test');
    assert.equal(result.manifest.executable.sha256, sha256(pe));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ------------------------------------------------------------ item 1: archive identity

test('archive digest must equal the operator-stated digest', () => {
  const zip = accepted();
  refuses(() => buildShawlManifestFiles(inputs(zip, { zipSha256: sha256(Buffer.from('other')) })), 'SHAWL_ZIP_DIGEST_MISMATCH');
});

test('archive file name must be exactly the pinned asset name', () => {
  const zip = accepted();
  for (const zipName of ['shawl-v1.9.1-win64.zip', 'Shawl-v1.9.0-win64.zip', 'shawl-v1.9.0-win64.zip.zip', 'archive.zip']) {
    refuses(() => buildShawlManifestFiles(inputs(zip, { zipName })), 'SHAWL_ASSET_NAME_INVALID');
  }
});

test('CLI refuses a wrong digest or a differently named archive before writing anything', () => {
  const { root, out } = workspace();
  try {
    stage(root, accepted());
    cliRefusal(runCli(cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64) })), 'SHAWL_ZIP_DIGEST_MISMATCH');
    const other = join(root, 'renamed.zip');
    writeFileSync(other, accepted());
    cliRefusal(runCli(cliArgs(root, out, { '--zip': other, '--zip-sha256': sha256(accepted()) })), 'SHAWL_ASSET_NAME_INVALID');
    assert.deepEqual(readdirSync(out), []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('archive and version files are read with a fixed bound and must be regular files', () => {
  const { root, out } = workspace();
  try {
    const digest = stage(root, accepted());
    writeFileSync(join(root, 'version.txt'), Buffer.alloc(1025, 0x61));
    cliRefusal(runCli(cliArgs(root, out, { '--zip-sha256': digest })), 'SHAWL_FILE_INVALID');
    writeFileSync(join(root, 'version.txt'), `${VERSION_TEXT}\n`);
    writeFileSync(join(root, ZIP_NAME), Buffer.alloc(64 * 1024 * 1024 + 1));
    cliRefusal(runCli(cliArgs(root, out, { '--zip-sha256': digest })), 'SHAWL_FILE_INVALID');
    cliRefusal(runCli(cliArgs(root, out, { '--zip-sha256': digest, '--zip': root })), 'SHAWL_FILE_INVALID');
    cliRefusal(runCli(cliArgs(root, out, { '--zip-sha256': digest, '--zip': join(root, 'missing', ZIP_NAME) })), 'SHAWL_FILE_INVALID');
    assert.deepEqual(readdirSync(out), []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ------------------------------------------------------------ ZIP container

const MIB = 1024 * 1024;
const REAL_SHAPE = { method: 8, flags: 8, madeBy: 0x032d, attributes: 0x81b60020 };
const unixAttributes = (mode) => ((mode << 16) >>> 0);

function unicodePathExtra(name) {
  const bytes = Buffer.from(name, 'latin1');
  const field = Buffer.alloc(9 + bytes.length);
  field.writeUInt16LE(0x7075, 0);
  field.writeUInt16LE(5 + bytes.length, 2);
  field[4] = 1;
  field.writeUInt32LE(crc32(Buffer.from('shawl.exe')) >>> 0, 5);
  bytes.copy(field, 9);
  return field;
}

function zip64Extra() {
  const field = Buffer.alloc(20);
  field.writeUInt16LE(0x0001, 0);
  field.writeUInt16LE(16, 2);
  return field;
}

test('ZIP reader accepts the shape of the real upstream archive and reports its one entry', () => {
  const result = readShawlZip(accepted([exe(REAL_SHAPE)]));
  assert.deepEqual(result.entries, [{ name: 'shawl.exe', byteLength: pe.length, crc32: (crc32(pe) >>> 0).toString(16).padStart(8, '0') }]);
  assert.deepEqual(result.executable, pe);
  assert.deepEqual(readShawlZip(accepted([exe()])).executable, pe);
  assert.deepEqual(readShawlZip(accepted([exe({ method: 8 })])).executable, pe);
});

test('ZIP requires exactly one entry', () => {
  zipRefusal(accepted([]), 'SHAWL_ZIP_EXECUTABLE_MISSING');
  zipRefusal(accepted([exe(), { name: 'LICENSE', data: Buffer.from('a') }]), 'SHAWL_ZIP_ENTRY_LIMIT');
  zipRefusal(accepted([{ name: 'LICENSE', data: Buffer.from('a') }, exe()]), 'SHAWL_ZIP_ENTRY_LIMIT');
  zipRefusal(accepted([exe(), exe()]), 'SHAWL_ZIP_ENTRY_LIMIT');
  zipRefusal(accepted([exe(REAL_SHAPE), exe(REAL_SHAPE)]), 'SHAWL_ZIP_ENTRY_LIMIT');
});

test('ZIP requires the entry name to be exactly shawl.exe', () => {
  for (const name of ['Shawl.exe', 'SHAWL.EXE', 'shawl.exe.txt', 'xshawl.exe', 'shawl.exe ', 'shawl.exe\0', 'dir/shawl.exe', 'dir\\shawl.exe', '/shawl.exe', 'shawl.exe/', '', 'LICENSE']) {
    zipRefusal(accepted([{ name, data: pe }]), 'SHAWL_ZIP_ENTRY_UNEXPECTED');
  }
});

test('ZIP refuses a name that differs between the central directory and the local header', () => {
  const made = makeZip([exe()]);
  const bytes = Buffer.from(made.bytes);
  bytes[made.meta[0].localOffset + 30] = 0x58;
  zipRefusal(bytes, 'SHAWL_ZIP_INVALID');
});

test('ZIP accepts no extra field in either header', () => {
  const unicodePath = unicodePathExtra('evil.dll');
  for (const [label, option] of [
    ['central unicode path', { extra: unicodePath }],
    ['local unicode path', { localExtra: unicodePath }],
    ['central and local unicode path', { extra: unicodePath, localExtra: unicodePath }],
    ['central zip64', { extra: zip64Extra() }],
    ['local zip64', { localExtra: zip64Extra() }],
    ['central and local zip64', { extra: zip64Extra(), localExtra: zip64Extra() }],
    ['central padding', { extra: Buffer.alloc(4) }],
    ['local padding', { localExtra: Buffer.alloc(4) }],
  ]) {
    assert.throws(() => readShawlZip(accepted([exe(option)])), (error) => error.code === 'SHAWL_ZIP_INVALID', label);
    assert.throws(() => readShawlZip(accepted([exe({ ...REAL_SHAPE, ...option })])), (error) => error.code === 'SHAWL_ZIP_INVALID', `${label} (real shape)`);
  }
});

test('ZIP refuses a stored entry with a data descriptor and accepts a deflated one, with or without the signature', () => {
  zipRefusal(accepted([exe({ flags: 8 })]), 'SHAWL_ZIP_METHOD');
  zipRefusal(accepted([exe({ flags: 8, descriptorSignature: false })]), 'SHAWL_ZIP_METHOD');
  for (const descriptorSignature of [true, false]) {
    const result = readShawlZip(accepted([exe({ method: 8, flags: 8, descriptorSignature })]));
    assert.deepEqual(result.executable, pe);
  }
});

test('ZIP with a data descriptor: local header values are zero or the central values', () => {
  const crc = crc32(pe) >>> 0;
  const compressed = deflateRawSync(pe).length;
  const deflated = { method: 8, flags: 8 };
  assert.deepEqual(readShawlZip(accepted([exe({ ...deflated, localCrc: crc, localCompressed: compressed, localSize: pe.length })])).executable, pe);
  zipRefusal(accepted([exe({ ...deflated, localCrc: crc ^ 1 })]), 'SHAWL_ZIP_INVALID');
  zipRefusal(accepted([exe({ ...deflated, localCompressed: compressed + 1 })]), 'SHAWL_ZIP_INVALID');
  zipRefusal(accepted([exe({ ...deflated, localSize: pe.length + 1 })]), 'SHAWL_ZIP_INVALID');
});

test('ZIP with a data descriptor: descriptor values must equal the central directory', () => {
  const deflated = { method: 8, flags: 8 };
  for (const descriptorSignature of [true, false]) {
    zipRefusal(accepted([exe({ ...deflated, descriptorSignature, descriptorCrc: (crc32(pe) ^ 1) >>> 0 })]), 'SHAWL_ZIP_INVALID');
    zipRefusal(accepted([exe({ ...deflated, descriptorSignature, descriptorCompressed: deflateRawSync(pe).length - 1 })]), 'SHAWL_ZIP_INVALID');
    zipRefusal(accepted([exe({ ...deflated, descriptorSignature, descriptorSize: pe.length + 1 })]), 'SHAWL_ZIP_INVALID');
  }
});

test('ZIP: only the allowed general purpose flag bits are accepted', () => {
  for (const flags of [0x0002, 0x0004, 0x0800, 0x0806]) {
    assert.deepEqual(readShawlZip(accepted([exe({ method: 8, flags })])).executable, pe, `flags 0x${flags.toString(16)}`);
  }
  for (const flags of [0x0001, 0x0040, 0x2000, 0x2041]) {
    zipRefusal(accepted([exe({ method: 8, flags })]), 'SHAWL_ZIP_ENCRYPTED');
  }
  for (const flags of [0x0010, 0x0020, 0x0100, 0x1000, 0x4000, 0x8000]) {
    zipRefusal(accepted([exe({ method: 8, flags })]), 'SHAWL_ZIP_METHOD');
  }
});

test('ZIP accepts only the stored and deflate methods', () => {
  for (const method of [1, 6, 9, 12, 14, 93, 95, 98]) {
    zipRefusal(accepted([exe({ method })]), 'SHAWL_ZIP_METHOD');
  }
});

test('ZIP refuses the DOS directory bit whatever host wrote the entry, and Unix modes that are not regular files', () => {
  for (const host of [0, 3, 10]) {
    const madeBy = (host << 8) | 0x1e;
    const unix = host === 3 ? unixAttributes(0o100644) : 0;
    assert.deepEqual(readShawlZip(accepted([exe({ madeBy, attributes: (unix | 0x20) >>> 0 })])).executable, pe, `host ${host} archive bit`);
    zipRefusal(accepted([exe({ madeBy, attributes: (unix | 0x10) >>> 0 })]), 'SHAWL_ZIP_ENTRY_TYPE');
  }
  assert.deepEqual(readShawlZip(accepted([exe({ madeBy: 0x031e, attributes: unixAttributes(0o100755) })])).executable, pe);
  assert.deepEqual(readShawlZip(accepted([exe({ madeBy: 0x031e, attributes: 0x20 })])).executable, pe);
  for (const mode of [0o120777, 0o040755, 0o060644, 0o020644, 0o010644, 0o140644]) {
    zipRefusal(accepted([exe({ madeBy: 0x031e, attributes: unixAttributes(mode) })]), 'SHAWL_ZIP_ENTRY_TYPE');
  }
  // The Unix mode is only read when the Unix host byte says it is one.
  assert.deepEqual(readShawlZip(accepted([exe({ madeBy: 0x001e, attributes: unixAttributes(0o120777) })])).executable, pe);
});

test('ZIP refuses ZIP64 markers in the end record, the central entry and a locator', () => {
  zipRefusal(accepted([exe()], { eocd: { count: 0xFFFF, countHere: 0xFFFF } }), 'SHAWL_ZIP_ZIP64');
  zipRefusal(accepted([exe()], { eocd: { count: 0xFFFF } }), 'SHAWL_ZIP_ZIP64');
  zipRefusal(accepted([exe()], { eocd: { countHere: 0xFFFF } }), 'SHAWL_ZIP_ZIP64');
  zipRefusal(accepted([exe()], { eocd: { directoryBytes: 0xFFFFFFFF } }), 'SHAWL_ZIP_ZIP64');
  zipRefusal(accepted([exe()], { eocd: { directoryOffset: 0xFFFFFFFF } }), 'SHAWL_ZIP_ZIP64');
  zipRefusal(accepted([exe({ usize: 0xFFFFFFFF })]), 'SHAWL_ZIP_ZIP64');
  zipRefusal(accepted([exe({ csize: 0xFFFFFFFF })]), 'SHAWL_ZIP_ZIP64');
  zipRefusal(accepted([exe({ disk: 0xFFFF })]), 'SHAWL_ZIP_ZIP64');
  const made = makeZip([exe()]);
  const offset = Buffer.from(made.bytes);
  offset.writeUInt32LE(0xFFFFFFFF, made.directoryOffset + 42);
  zipRefusal(offset, 'SHAWL_ZIP_ZIP64');
  const plain = accepted();
  const locator = Buffer.alloc(20);
  locator.writeUInt32LE(0x07064b50, 0);
  zipRefusal(Buffer.concat([plain.subarray(0, plain.length - 22), locator, plain.subarray(plain.length - 22)]), 'SHAWL_ZIP_ZIP64');
});

test('ZIP refuses multi-disk archives', () => {
  zipRefusal(accepted([exe({ disk: 1 })]), 'SHAWL_ZIP_MULTIDISK');
  zipRefusal(accepted([exe()], { eocd: { disk: 1 } }), 'SHAWL_ZIP_MULTIDISK');
  zipRefusal(accepted([exe()], { eocd: { directoryDisk: 1 } }), 'SHAWL_ZIP_MULTIDISK');
  zipRefusal(accepted([exe()], { eocd: { countHere: 2 } }), 'SHAWL_ZIP_MULTIDISK');
});

test('ZIP refuses a central directory that disagrees with a local header', () => {
  const base = makeZip([exe()]);
  const patch = (offset, write) => {
    const bytes = Buffer.from(base.bytes);
    write(bytes, base.meta[0].localOffset + offset);
    return bytes;
  };
  zipRefusal(patch(8, (b, o) => b.writeUInt16LE(8, o)), 'SHAWL_ZIP_INVALID');
  zipRefusal(patch(6, (b, o) => b.writeUInt16LE(0x0800, o)), 'SHAWL_ZIP_INVALID');
  zipRefusal(patch(14, (b, o) => b.writeUInt32LE(1, o)), 'SHAWL_ZIP_INVALID');
  zipRefusal(patch(18, (b, o) => b.writeUInt32LE(pe.length + 1, o)), 'SHAWL_ZIP_INVALID');
  zipRefusal(patch(22, (b, o) => b.writeUInt32LE(pe.length + 1, o)), 'SHAWL_ZIP_INVALID');
  zipRefusal(patch(0, (b, o) => b.writeUInt32LE(0, o)), 'SHAWL_ZIP_INVALID');
});

test('ZIP refuses bytes the end record does not account for', () => {
  const plain = accepted();
  zipRefusal(Buffer.concat([plain, Buffer.from([0])]), 'SHAWL_ZIP_INVALID');
  zipRefusal(accepted([exe()], { prefix: Buffer.from('LEAD') }), 'SHAWL_ZIP_INVALID');
  zipRefusal(accepted([exe()], { gap: Buffer.from('GAP!') }), 'SHAWL_ZIP_INVALID');
  zipRefusal(accepted([exe()], { eocd: { comment: 1 } }), 'SHAWL_ZIP_INVALID');
  zipRefusal(accepted([exe()], { eocd: { directoryBytes: 1 } }), 'SHAWL_ZIP_INVALID');
  zipRefusal(accepted([exe()], { eocd: { directoryOffset: 0 } }), 'SHAWL_ZIP_INVALID');
  zipRefusal(plain.subarray(0, plain.length - 1), 'SHAWL_ZIP_INVALID');
  zipRefusal(plain.subarray(0, plain.length - 22), 'SHAWL_ZIP_INVALID');
  zipRefusal(Buffer.alloc(10), 'SHAWL_ZIP_INVALID');
  zipRefusal(Buffer.alloc(40), 'SHAWL_ZIP_INVALID');
  const made = makeZip([exe()]);
  const inside = Buffer.concat([made.bytes.subarray(0, made.bytes.length - 22), Buffer.from('JUNK'), made.bytes.subarray(made.bytes.length - 22)]);
  inside.writeUInt32LE(made.directoryLength + 4, inside.length - 22 + 12);
  zipRefusal(inside, 'SHAWL_ZIP_INVALID');
  zipRefusal(accepted([exe({ method: 8, junk: Buffer.from('JUNK') })]), 'SHAWL_ZIP_INVALID');
  zipRefusal(accepted([exe({ comment: 3 })]), 'SHAWL_ZIP_INVALID');
});

test('ZIP refuses a central entry without its signature, a local zero without a descriptor, and input that is not a Buffer', () => {
  const made = makeZip([exe()]);
  const unsigned = Buffer.from(made.bytes);
  unsigned.writeUInt32LE(0, made.directoryOffset);
  zipRefusal(unsigned, 'SHAWL_ZIP_INVALID');
  // Zero in a local header means "see the descriptor" only when the descriptor flag is set.
  zipRefusal(accepted([exe({ localCrc: 0 })]), 'SHAWL_ZIP_INVALID');
  zipRefusal(accepted([exe({ localCompressed: 0 })]), 'SHAWL_ZIP_INVALID');
  zipRefusal(accepted([exe({ localSize: 0 })]), 'SHAWL_ZIP_INVALID');
  zipRefusal(new Uint8Array(made.bytes), 'SHAWL_ZIP_INVALID');
  zipRefusal(made.bytes.toString('latin1'), 'SHAWL_ZIP_INVALID');
});

test('ZIP refuses data or descriptor extents that run past the end of the archive', () => {
  zipRefusal(accepted([exe({ csize: 0x7FFFFFFF })]), 'SHAWL_ZIP_INVALID');
  zipRefusal(accepted([exe({ method: 8, flags: 8, csize: 0x7FFFFFFF })]), 'SHAWL_ZIP_INVALID');
  // A central entry that claims more name bytes than the archive holds.
  const made = makeZip([exe()]);
  const longName = Buffer.from(made.bytes);
  longName.writeUInt16LE(0xFFFF, made.directoryOffset + 28);
  zipRefusal(longName, 'SHAWL_ZIP_ENTRY_UNEXPECTED');
  // A local header that claims more name bytes than the archive holds.
  const localName = Buffer.from(made.bytes);
  localName.writeUInt16LE(0xFFFF, 26);
  zipRefusal(localName, 'SHAWL_ZIP_INVALID');
  // Every proper prefix of a valid archive is refused.
  for (let length = 0; length < made.bytes.length; length += 97) zipRefusal(made.bytes.subarray(0, length), 'SHAWL_ZIP_INVALID');
});

test('ZIP refuses an extra field length declared in either header even when no bytes follow', () => {
  const made = makeZip([exe()]);
  const central = Buffer.from(made.bytes);
  central.writeUInt16LE(4, made.directoryOffset + 30);
  zipRefusal(central, 'SHAWL_ZIP_INVALID');
  const local = Buffer.from(made.bytes);
  local.writeUInt16LE(4, made.meta[0].localOffset + 28);
  zipRefusal(local, 'SHAWL_ZIP_INVALID');
});

test('ZIP refuses a CRC-32 mismatch for stored and deflated entries', () => {
  zipRefusal(accepted([exe({ crc: (crc32(pe) ^ 1) >>> 0 })]), 'SHAWL_ZIP_CRC_MISMATCH');
  zipRefusal(accepted([exe({ method: 8, crc: (crc32(pe) ^ 1) >>> 0 })]), 'SHAWL_ZIP_CRC_MISMATCH');
});

test('ZIP refuses declared sizes the data does not have', () => {
  zipRefusal(accepted([exe({ method: 8, usize: pe.length + 1 })]), 'SHAWL_ZIP_INVALID');
  zipRefusal(accepted([exe({ usize: pe.length + 1 })]), 'SHAWL_ZIP_INVALID');
  zipRefusal(accepted([exe({ csize: pe.length - 1 })]), 'SHAWL_ZIP_INVALID');
  zipRefusal(accepted([exe({ method: 8, csize: deflateRawSync(pe).length - 1 })]), 'SHAWL_ZIP_INVALID');
});

test('ZIP bounds the declared size at 64 MiB', () => {
  const exact = Buffer.alloc(64 * MIB);
  assert.equal(readShawlZip(accepted([{ name: 'shawl.exe', data: exact, method: 8 }])).executable.length, 64 * MIB);
  zipRefusal(accepted([exe({ method: 8, usize: 64 * MIB + 1 })]), 'SHAWL_ZIP_ENTRY_LIMIT');
  zipRefusal(accepted([exe({ usize: 64 * MIB + 1 })]), 'SHAWL_ZIP_ENTRY_LIMIT');
  zipRefusal(accepted([exe({ method: 8, usize: 1024 * MIB + 1 })]), 'SHAWL_ZIP_ENTRY_LIMIT');
});

test('ZIP refuses a deflate stream that inflates to more than its declared size', () => {
  // The declared size is smaller than the data really has, in the central
  // header and, when present, in the descriptor.
  zipRefusal(accepted([exe({ method: 8, usize: pe.length - 1 })]), 'SHAWL_ZIP_ENTRY_LIMIT');
  zipRefusal(accepted([exe({ method: 8, flags: 8, usize: pe.length - 1 })]), 'SHAWL_ZIP_ENTRY_LIMIT');
  zipRefusal(accepted([exe({ method: 8, flags: 8, usize: 1 })]), 'SHAWL_ZIP_ENTRY_LIMIT');
});

// ------------------------------------------------------------ item 3: PE

test('PE check reports an unsigned PE32+ x64 image with its empty certificate table', () => {
  assert.deepEqual(inspectShawlPe(makePe()), { machine: 0x8664, certificateTable: { address: 0, size: 0 }, authenticode: 'unsigned' });
});

test('PE check refuses an image that carries a certificate table', () => {
  refuses(() => inspectShawlPe(makePe({ certAddress: 0x1000, certSize: 0x200 })), 'SHAWL_PE_SIGNED');
  refuses(() => inspectShawlPe(makePe({ certAddress: 0x1000 })), 'SHAWL_PE_SIGNED');
  refuses(() => inspectShawlPe(makePe({ certSize: 8 })), 'SHAWL_PE_SIGNED');
});

test('PE check refuses wrong signatures, machine, optional-header magic and malformed headers', () => {
  const mutate = (fn) => { const image = makePe(); fn(image); return image; };
  const bad = [
    mutate((image) => image.write('ZM', 0, 'latin1')),
    mutate((image) => image.writeUInt32LE(0x10, 0x3c)),
    mutate((image) => image.writeUInt32LE(0xFFFFFFF0, 0x3c)),
    mutate((image) => image.write('PX', 0x80, 'latin1')),
    makePe({ machine: 0x14c }),
    makePe({ machine: 0xaa64 }),
    makePe({ magic: 0x10b }),
    makePe({ directories: 4 }),
    makePe({ directories: 17 }),
    mutate((image) => image.writeUInt16LE(112 + 8 * 10, 0x80 + 20)),
    makePe({ sections: 0 }),
    mutate((image) => image.writeUInt16LE(100, 0x80 + 20)),
    mutate((image) => image.writeUInt32LE(17, 0x80 + 24 + 108)),
    makePe().subarray(0, 0x20),
    makePe().subarray(0, 0x80 + 24 + 100),
    makePe().subarray(0, 0x80 + 24 + 240 + 39),
    makePe({ certAddress: 0, certSize: 0 }).subarray(0, 0x80 + 20),
  ];
  for (const image of bad) refuses(() => inspectShawlPe(image), 'SHAWL_PE_INVALID');
});

test('PE check refuses a PE header placed inside the DOS header area', () => {
  const image = makePe();
  const headerBytes = 24 + (112 + 16 * 8) + 40;
  const place = (offset) => {
    const moved = Buffer.alloc(image.length, 0x90);
    moved.write('MZ', 0, 'latin1');
    moved.fill(0, 2, 0x40);
    image.copy(moved, offset, 0x80, 0x80 + headerBytes);
    moved.writeUInt32LE(offset, 0x3c);
    return moved;
  };
  refuses(() => inspectShawlPe(place(0x20)), 'SHAWL_PE_INVALID');
  assert.equal(inspectShawlPe(place(0x40)).authenticode, 'unsigned');
});

test('a signed or non-x64 executable inside the archive refuses the build', () => {
  refuses(() => buildShawlManifestFiles(inputs(accepted([{ name: 'shawl.exe', data: makePe({ certAddress: 1, certSize: 1 }) }]))), 'SHAWL_PE_SIGNED');
  refuses(() => buildShawlManifestFiles(inputs(accepted([{ name: 'shawl.exe', data: makePe({ machine: 0x14c }) }]))), 'SHAWL_PE_INVALID');
});

// ------------------------------------------------------------ item 4: version output

test('version output: one trailing line ending is stripped and nothing else is changed', () => {
  assert.equal(parseVersionOutput(Buffer.from(`${VERSION_TEXT}\n`)), VERSION_TEXT);
  assert.equal(parseVersionOutput(Buffer.from(`${VERSION_TEXT}\r\n`)), VERSION_TEXT);
  assert.equal(parseVersionOutput(Buffer.from(VERSION_TEXT)), VERSION_TEXT);
  assert.equal(parseVersionOutput(Buffer.from(`  ${VERSION_TEXT}  \n`)), `  ${VERSION_TEXT}  `);
  refuses(() => parseVersionOutput(Buffer.from(`${VERSION_TEXT}\n\n`)), 'SHAWL_VERSION_OUTPUT_INVALID');
  refuses(() => parseVersionOutput(Buffer.from(`${VERSION_TEXT}\r\n\r\n`)), 'SHAWL_VERSION_OUTPUT_INVALID');
});

test('version output refuses empty, invalid UTF-8, BOM, controls, oversize text and a missing version', () => {
  for (const bytes of [
    Buffer.alloc(0),
    Buffer.from('\n'),
    Buffer.from([0x73, 0xff, 0x31, 0x2e, 0x39, 0x2e, 0x30]),
    Buffer.from(`\uFEFF${VERSION_TEXT}`),
    Buffer.from(`${VERSION_TEXT}\u0000`),
    Buffer.from(`shawl 1.9.0 ${'x'.repeat(250)}`),
    Buffer.from('shawl 1.8.0'),
  ]) refuses(() => parseVersionOutput(bytes), 'SHAWL_VERSION_OUTPUT_INVALID');
  assert.equal(parseVersionOutput(Buffer.from(`shawl 1.9.0${'x'.repeat(245)}`)).length, 256);
});

// ------------------------------------------------------------ item 5: outputs

test('existing outputs are never overwritten and nothing is written when either exists', () => {
  for (const existing of [MANIFEST_NAME, EXECUTABLE_NAME]) {
    const { root, out } = workspace();
    try {
      const digest = stage(root, accepted());
      writeFileSync(join(out, existing), 'KEEP');
      cliRefusal(runCli(cliArgs(root, out, { '--zip-sha256': digest })), 'SHAWL_OUTPUT_EXISTS');
      assert.deepEqual(readdirSync(out), [existing]);
      assert.equal(readFileSync(join(out, existing), 'utf8'), 'KEEP');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }
});

test('a second run into the same directory refuses and leaves the first outputs intact', () => {
  const { root, out } = workspace();
  try {
    const digest = stage(root, accepted());
    assert.equal(runCli(cliArgs(root, out, { '--zip-sha256': digest })).status, 0);
    const before = [readFileSync(join(out, MANIFEST_NAME)), readFileSync(join(out, EXECUTABLE_NAME))];
    cliRefusal(runCli(cliArgs(root, out, { '--zip-sha256': digest })), 'SHAWL_OUTPUT_EXISTS');
    assert.deepEqual([readFileSync(join(out, MANIFEST_NAME)), readFileSync(join(out, EXECUTABLE_NAME))], before);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('the output directory must exist and be a directory', () => {
  const { root, out } = workspace();
  try {
    const digest = stage(root, accepted());
    cliRefusal(runCli(cliArgs(root, out, { '--zip-sha256': digest, '--output-directory': join(root, 'absent') })), 'SHAWL_OUTPUT_INVALID');
    cliRefusal(runCli(cliArgs(root, out, { '--zip-sha256': digest, '--output-directory': join(root, 'version.txt') })), 'SHAWL_OUTPUT_INVALID');
    assert.equal(existsSync(join(root, 'absent')), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('refusals before the first write leave the output directory empty', () => {
  const { root, out } = workspace();
  try {
    const cases = [
      [accepted([exe({ crc: 1 })]), `${VERSION_TEXT}\n`, 'SHAWL_ZIP_CRC_MISMATCH'],
      [accepted([{ name: 'shawl.exe', data: makePe({ certSize: 8, certAddress: 8 }) }]), `${VERSION_TEXT}\n`, 'SHAWL_PE_SIGNED'],
      [accepted(), 'shawl 1.8.0\n', 'SHAWL_VERSION_OUTPUT_INVALID'],
    ];
    for (const [zip, version, code] of cases) {
      const digest = stage(root, zip, version);
      cliRefusal(runCli(cliArgs(root, out, { '--zip-sha256': digest })), code);
      assert.deepEqual(readdirSync(out), []);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('manifest assembly refuses malformed operator values before looking at the archive', () => {
  const zip = accepted();
  for (const over of [
    { zipSha256: sha256(zip).toUpperCase() },
    { zipSha256: 'a'.repeat(63) },
    { zipSha256: undefined },
    { assetId: 0 },
    { assetId: 1.5 },
    { assetId: '410957225' },
    { releaseSequence: 0 },
    { releaseSequence: -1 },
    { releaseSequence: Number.MAX_SAFE_INTEGER + 1 },
  ]) refuses(() => buildShawlManifestFiles(inputs(zip, over)), 'SHAWL_ARGUMENTS_INVALID');
});

test('manifest assembly refuses values the manifest validator rejects', () => {
  const zip = accepted();
  refuses(() => buildShawlManifestFiles(inputs(zip, { keyId: 'bad key!' })), 'SHAWL_MANIFEST_INVALID');
  refuses(() => buildShawlManifestFiles(inputs(zip, { projectTag: 'bad tag' })), 'SHAWL_MANIFEST_INVALID');
});

test('a failing second write removes the first output and reports a partial failure', () => {
  const { root, out } = workspace();
  try {
    const files = [{ name: EXECUTABLE_NAME, bytes: Buffer.from('exe') }, { name: MANIFEST_NAME, bytes: Buffer.from('manifest') }];
    let opens = 0;
    const io = {
      openSync: (...args) => { opens += 1; if (opens === 2) throw new Error('disk full'); return openSyncReal(...args); },
      writeSync: writeSyncReal, fsyncSync: fsyncSyncReal, closeSync: closeSyncReal, unlinkSync: unlinkSyncReal,
    };
    refuses(() => writeExclusiveOutputs(out, files, io), 'SHAWL_OUTPUT_PARTIAL', 0);
    assert.deepEqual(readdirSync(out), []);

    opens = 0;
    const stuck = { ...io, unlinkSync: () => { throw new Error('locked'); } };
    refuses(() => writeExclusiveOutputs(out, files, stuck), 'SHAWL_OUTPUT_PARTIAL', 1);
    assert.deepEqual(readdirSync(out), [EXECUTABLE_NAME]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('outputs are written in full when the file system accepts only part of each write, then synced and closed', () => {
  const { root, out } = workspace();
  try {
    const files = [{ name: EXECUTABLE_NAME, bytes: Buffer.from('exe-bytes') }, { name: MANIFEST_NAME, bytes: Buffer.from('manifest') }];
    const events = [];
    const io = {
      openSync: openSyncReal,
      writeSync: (fd, bytes, offset, length) => { events.push('write'); return writeSyncReal(fd, bytes, offset, Math.min(length, 2)); },
      fsyncSync: (fd) => { events.push('fsync'); return fsyncSyncReal(fd); },
      closeSync: (fd) => { events.push('close'); return closeSyncReal(fd); },
      unlinkSync: unlinkSyncReal,
    };
    const paths = writeVerifiedOutputs(out, files, io);
    assert.deepEqual(readFileSync(paths[0]), files[0].bytes);
    assert.deepEqual(readFileSync(paths[1]), files[1].bytes);
    const perFile = (bytes) => [...Array(Math.ceil(bytes / 2)).fill('write'), 'fsync', 'close'];
    assert.deepEqual(events, [...perFile(9), ...perFile(8)]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('a failing write closes the descriptor it opened and removes the file', () => {
  const { root, out } = workspace();
  try {
    const closed = [];
    const io = {
      openSync: openSyncReal,
      writeSync: () => { throw new Error('disk full'); },
      fsyncSync: fsyncSyncReal,
      closeSync: (fd) => { closed.push(fd); return closeSyncReal(fd); },
      unlinkSync: unlinkSyncReal,
    };
    refuses(() => writeExclusiveOutputs(out, [{ name: EXECUTABLE_NAME, bytes: Buffer.from('a') }, { name: MANIFEST_NAME, bytes: Buffer.from('b') }], io), 'SHAWL_OUTPUT_FAILED', 0);
    assert.equal(closed.length, 1);
    assert.deepEqual(readdirSync(out), []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('outputs are opened with exclusive creation', () => {
  const { root, out } = workspace();
  try {
    const flags = [];
    const io = { openSync: (path, flag, mode) => { flags.push(flag); return openSyncReal(path, flag, mode); }, writeSync: writeSyncReal, fsyncSync: fsyncSyncReal, closeSync: closeSyncReal, unlinkSync: unlinkSyncReal };
    writeExclusiveOutputs(out, [{ name: EXECUTABLE_NAME, bytes: Buffer.from('a') }, { name: MANIFEST_NAME, bytes: Buffer.from('b') }], io);
    assert.equal(flags.length, 2);
    for (const flag of flags) assert.equal((flag & constants.O_EXCL) !== 0 && (flag & constants.O_TRUNC) === 0, true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('a failing first write is not reported as partial', () => {
  const { root, out } = workspace();
  try {
    const io = { openSync: () => { throw new Error('denied'); }, writeSync: writeSyncReal, fsyncSync: fsyncSyncReal, closeSync: closeSyncReal, unlinkSync: unlinkSyncReal };
    refuses(() => writeExclusiveOutputs(out, [{ name: EXECUTABLE_NAME, bytes: Buffer.from('a') }, { name: MANIFEST_NAME, bytes: Buffer.from('b') }], io), 'SHAWL_OUTPUT_FAILED', 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('written outputs are re-read and compared with what was intended', () => {
  const { root, out } = workspace();
  try {
    const files = [{ name: EXECUTABLE_NAME, bytes: Buffer.from('exe-bytes') }, { name: MANIFEST_NAME, bytes: Buffer.from('manifest') }];
    const paths = writeExclusiveOutputs(out, files);
    verifyWrittenOutputs(paths, files);
    writeFileSync(paths[1], 'manifesT');
    refuses(() => verifyWrittenOutputs(paths, files), 'SHAWL_OUTPUT_MISMATCH', 2);
    writeFileSync(paths[1], 'manifest-longer');
    refuses(() => verifyWrittenOutputs(paths, files), 'SHAWL_OUTPUT_MISMATCH', 2);
    rmSync(paths[0]);
    refuses(() => verifyWrittenOutputs(paths, files), 'SHAWL_OUTPUT_MISMATCH', 2);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('writeVerifiedOutputs creates both files and returns their paths when the bytes read back are the intended ones', () => {
  const { root, out } = workspace();
  try {
    const files = [{ name: EXECUTABLE_NAME, bytes: Buffer.from('exe-bytes') }, { name: MANIFEST_NAME, bytes: Buffer.from('manifest') }];
    const paths = writeVerifiedOutputs(out, files);
    assert.deepEqual(paths, [join(out, EXECUTABLE_NAME), join(out, MANIFEST_NAME)]);
    assert.deepEqual(readFileSync(paths[0]), files[0].bytes);
    assert.deepEqual(readFileSync(paths[1]), files[1].bytes);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('writeVerifiedOutputs refuses when a write reports success but stored different or fewer bytes', () => {
  const files = [{ name: EXECUTABLE_NAME, bytes: Buffer.from('exe-bytes') }, { name: MANIFEST_NAME, bytes: Buffer.from('manifest') }];
  const lying = {
    different: (fd, bytes, offset, length) => {
      const altered = Buffer.from(bytes);
      altered[offset] ^= 0xff;
      writeSyncReal(fd, altered, offset, length);
      return length;
    },
    fewer: (fd, bytes, offset, length) => {
      writeSyncReal(fd, bytes, offset, length - 1);
      return length;
    },
  };
  for (const [label, lie] of Object.entries(lying)) {
    for (const lieOnCall of [1, 2]) {
      const { root, out } = workspace();
      try {
        let calls = 0;
        const io = {
          openSync: openSyncReal,
          writeSync: (...args) => { calls += 1; return calls === lieOnCall ? lie(...args) : writeSyncReal(...args); },
          fsyncSync: fsyncSyncReal, closeSync: closeSyncReal, unlinkSync: unlinkSyncReal,
        };
        refuses(() => writeVerifiedOutputs(out, files, io), 'SHAWL_OUTPUT_MISMATCH', 2);
        assert.equal(calls, 2, `${label} ${lieOnCall}`);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    }
  }
});

// The CLI is run with a preload that replaces fs functions before the tool is
// loaded, so run() itself can be shown to read back what it wrote and to
// notice an input file that changes while it is read.
function runCliWithPreload(root, source, args) {
  const preload = join(root, 'preload.cjs');
  writeFileSync(preload, source);
  return spawnSync(process.execPath, ['--require', preload, script, ...args], { encoding: 'utf8', windowsHide: true });
}

test('CLI refuses and reports two writes when the file system stores fewer bytes than a write reported', () => {
  const { root, out } = workspace();
  try {
    const digest = stage(root, accepted());
    // The executable is the only buffer starting with "MZ"; the manifest is JSON.
    const result = runCliWithPreload(root, [
      "const fs = require('node:fs');",
      'const real = fs.writeSync;',
      'fs.writeSync = (fd, buffer, offset, length, position) => {',
      '  if (Buffer.isBuffer(buffer) && buffer[offset] === 0x4d && buffer[offset + 1] === 0x5a) {',
      '    real(fd, buffer, offset, length - 1, position);',
      '    return length;',
      '  }',
      '  return real(fd, buffer, offset, length, position);',
      '};',
    ].join('\n'), cliArgs(root, out, { '--zip-sha256': digest }));
    cliRefusal(result, 'SHAWL_OUTPUT_MISMATCH', 2);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('CLI refuses an input file that is replaced by another file while it is being read', () => {
  const { root, out } = workspace();
  try {
    const digest = stage(root, accepted());
    const result = runCliWithPreload(root, [
      "const fs = require('node:fs');",
      `const zip = ${JSON.stringify(join(root, ZIP_NAME))};`,
      'const realOpen = fs.openSync;',
      'const realRead = fs.readSync;',
      'let zipFd = -1;',
      'let replaced = false;',
      'fs.openSync = (...args) => { const fd = realOpen(...args); if (args[0] === zip) zipFd = fd; return fd; };',
      'fs.readSync = (...args) => {',
      '  const count = realRead(...args);',
      '  if (!replaced && args[0] === zipFd && count > 0) {',
      '    replaced = true;',
      '    const same = fs.readFileSync(zip);',
      '    fs.renameSync(zip, zip + ".old");',
      '    fs.writeFileSync(zip, same);',
      '  }',
      '  return count;',
      '};',
    ].join('\n'), cliArgs(root, out, { '--zip-sha256': digest }));
    cliRefusal(result, 'SHAWL_FILE_INVALID');
    assert.deepEqual(readdirSync(out), []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('CLI refuses an input file that changes while it is being read', () => {
  const { root, out } = workspace();
  try {
    const digest = stage(root, accepted());
    const result = runCliWithPreload(root, [
      "const fs = require('node:fs');",
      `const zip = ${JSON.stringify(join(root, ZIP_NAME))};`,
      'const realOpen = fs.openSync;',
      'const realRead = fs.readSync;',
      'let zipFd = -1;',
      'let grown = false;',
      'fs.openSync = (...args) => { const fd = realOpen(...args); if (args[0] === zip) zipFd = fd; return fd; };',
      'fs.readSync = (...args) => {',
      '  const count = realRead(...args);',
      '  if (!grown && args[0] === zipFd && count > 0) {',
      '    grown = true;',
      "    fs.appendFileSync(zip, 'x');",
      '  }',
      '  return count;',
      '};',
    ].join('\n'), cliArgs(root, out, { '--zip-sha256': digest }));
    cliRefusal(result, 'SHAWL_FILE_INVALID');
    assert.deepEqual(readdirSync(out), []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ------------------------------------------------------------ arguments

test('arguments: every flag exactly once, absolute paths, strict digest and integers', () => {
  const { root, out } = workspace();
  try {
    const good = cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64) });
    assert.equal(parseArguments(good).assetId, 410957225);
    for (const keyId of ['shawl-offline-2026-09-r1', 'K', 'a.b_c-d', 'k'.repeat(128)]) {
      assert.equal(parseArguments(cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--key-id': keyId })).keyId, keyId);
    }
    for (const projectTag of ['v0.3.1', 'v0.3.1-rc.17', 'T', 'v'.repeat(128)]) {
      assert.equal(parseArguments(cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--project-tag': projectTag })).projectTag, projectTag);
    }
    const without = (flag) => good.filter((value, index) => !(value === flag || good[index - 1] === flag));
    const bad = [
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--key-id': 'bad key!' }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--key-id': '-leading-dash' }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--key-id': '.leading-dot' }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--key-id': 'k\u00e9y' }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--project-tag': 'bad tag' }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--project-tag': '.v1' }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--project-tag': 'v'.repeat(129) }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--project-tag': 'a/b' }),
      without('--project-tag'),
      [...good, '--zip', join(root, 'x.zip')],
      good.slice(0, -2),
      cliArgs(root, out, { '--zip-sha256': 'A'.repeat(64) }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(63) }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--zip': 'relative.zip' }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--version-output': 'relative.txt' }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--output-directory': 'relative' }),
      // A non-normalized absolute path, written with this platform's separator.
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--zip': `${root}${sep}..${sep}${ZIP_NAME}` }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--asset-id': '0' }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--asset-id': '012' }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--asset-id': '1.5' }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--asset-id': '99999999999999999' }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--release-sequence': '-1' }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--key-id': 'x'.repeat(129) }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--project-tag': 'a\nb' }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--unknown': 'x' }),
      good.map((value) => (value === '--project-tag' ? '--zip' : value)),
      good.map((value) => (value === '--project-tag' ? '--bogus' : value)),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--project-tag': '--tag' }),
      cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--asset-id': '9999999999999999' }),
    ];
    // Position-for-position replacements that keep the argument count.
    const replaceValue = (flag, value) => good.map((entry, index) => (good[index - 1] === flag ? value : entry));
    bad.push(
      replaceValue('--asset-id', ''),
      replaceValue('--zip', ''),
      replaceValue('--output-directory', ''),
      replaceValue('--key-id', ''),
      replaceValue('--project-tag', ''),
      replaceValue('--zip', '--zip'),
      replaceValue('--release-sequence', ''),
      replaceValue('--asset-id', 410957225),
      replaceValue('--release-sequence', 7),
      replaceValue('--zip', 'a\u0000b'),
      replaceValue('--zip', `${join(root, 'a')}\u2028`),
      replaceValue('--zip', `${join(root, 'a')}\u0085`),
      replaceValue('--zip', `${join(root, 'a')}\ud800`),
      replaceValue('--zip', join(root, 'x'.repeat(4100))),
      good.map((entry, index) => (entry === '--asset-id' ? '--zip' : entry)),
      good.map((entry) => (entry === '--asset-id' ? '--assetid' : entry)),
      good.map((entry, index) => (index % 2 === 0 ? entry : (index === 1 ? 7 : entry))),
    );
    for (const args of bad) refuses(() => parseArguments(args), 'SHAWL_ARGUMENTS_INVALID');
    const cli = runCli(without('--project-tag'));
    cliRefusal(cli, 'SHAWL_ARGUMENTS_INVALID');
    assert.equal(cli.stderr.includes(root), false);
    // An invalid key id or tag is refused before the archive is even opened.
    cliRefusal(runCli(cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--key-id': 'bad key!' })), 'SHAWL_ARGUMENTS_INVALID');
    cliRefusal(runCli(cliArgs(root, out, { '--zip-sha256': 'a'.repeat(64), '--project-tag': 'bad tag' })), 'SHAWL_ARGUMENTS_INVALID');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
