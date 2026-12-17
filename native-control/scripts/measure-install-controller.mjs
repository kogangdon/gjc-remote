// Separate local build step. Never load a supplied candidate or release image.
import { createHash } from 'node:crypto';
import { constants, closeSync, fstatSync, openSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { canonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { assertControllerNativeExports, controllerNativeContract } from '../src/service-controller-native-provenance.js';

const path = fileURLToPath(new URL('../build/Release/native_install_controller.node', import.meta.url));
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
if (process.argv.length !== 2 || process.platform !== 'linux' || process.arch !== 'x64' ||
    process.getuid() === 0 || process.getuid() !== process.geteuid() || realpathSync(path) !== path) {
  throw new Error('Expected a nonprivileged local Linux x64 controller build');
}
const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
let receipt;
try {
  const before = fstatSync(fd, { bigint: true });
  if (!before.isFile() || before.size < 1n || before.size > 16777216n ||
      before.uid !== BigInt(process.getuid()) || (before.mode & 0o6022n) !== 0n) {
    throw new Error('Unsafe controller build');
  }
  const addonSha256 = hash(readFileSync(fd));
  const module = { exports: {} };
  process.dlopen(module, `/proc/self/fd/${fd}`);
  assertControllerNativeExports(module.exports);
  const after = fstatSync(fd, { bigint: true });
  if (after.size !== before.size || after.ctimeNs !== before.ctimeNs || after.mtimeNs !== before.mtimeNs) {
    throw new Error('Controller changed during measurement');
  }
  receipt = canonicalJsonBytes({ kind: 'linux-x64-install-controller', addonSha256,
    contractSha256: hash(canonicalJsonBytes(controllerNativeContract)) });
} finally { closeSync(fd); }
writeFileSync(new URL('../build/Release/native_install_controller.measurement.json', import.meta.url),
  receipt, { flag: 'wx', mode: 0o600 });
process.stdout.write(receipt);
