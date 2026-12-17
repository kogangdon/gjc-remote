import { encodeInstalledServiceStatusNativeMetadata } from '../src/service-status-native-provenance.js';

// stdout is a single unsigned canonical manifest, never an authentication claim.
// No signing, output-file, target, policy, or path-selection flags exist.
let outputFailed = false;
process.stdout.on('error', () => { outputFailed = true; process.exitCode = 1; });
process.stderr.on('error', () => { outputFailed = true; process.exitCode = 1; });
function write(stream, bytes) {
  return new Promise((resolve, reject) => {
    stream.write(bytes, (error) => error ? reject(error) : resolve());
  });
}
try {
  if (process.argv.length !== 2) throw new Error('arguments');
  const bytes = await encodeInstalledServiceStatusNativeMetadata();
  // Acquisition AND all cleanup succeeded before any publication.
  await write(process.stderr, 'UNSIGNED private-native metadata; no authentication or activation.\n');
  if (!outputFailed) await write(process.stdout, bytes);
} catch {
  process.exitCode = 1;
  // Never replace partial/failed stdout with diagnostic text or another object.
  if (!outputFailed) {
    try { await write(process.stderr, 'PRIVATE_NATIVE_METADATA_FAILED\n'); } catch { /* stderr failure is terminal. */ }
  }
}
