// G004 offline prepare/inspect/report join. Deliberately no WSL, root, install, stop,
// report collection or approval-dispatch command exists in this program.
import { realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJsonBytes } from '../shared/strict-json.js';
import { prepareFirstInstallCandidate, inspectFirstInstallCandidate } from './linux-first-install-stage.mjs';

export function parseFirstInstallArguments(argv) {
  const invalid = () => { throw Object.assign(new Error('FIRST_INSTALL_USAGE'), { code: 'FIRST_INSTALL_USAGE' }); };
  if (!Array.isArray(argv) || !argv.every((item) => typeof item === 'string')) invalid();
  const command = argv[0];
  const flags = command === 'prepare' ? ['--output', '--inputs'] : command === 'inspect-stage' ? ['--candidate'] :
    command === 'verify-reports' ? ['--candidate', '--binding', '--evidence'] : null;
  if (!flags || argv.length !== 1 + flags.length * 2) invalid();
  const values = {};
  for (let index = 1; index < argv.length; index += 2) {
    const flag = argv[index], value = argv[index + 1];
    if (!flags.includes(flag) || Object.hasOwn(values, flag) || !value || value.startsWith('--') || /[\x00-\x1f]/.test(value)) invalid();
    values[flag] = resolve(value);
  }
  if (command === 'verify-reports') return { command, input: {
    candidate: values['--candidate'], binding: values['--binding'], evidence: values['--evidence'],
  } };
  return command === 'prepare'
    ? { command, input: { output: values['--output'], inputs: values['--inputs'] } }
    : { command, input: { candidate: values['--candidate'] } };
}
export async function runFirstInstallOffline(argv) {
  const parsed = parseFirstInstallArguments(argv);
  if (parsed.command === 'verify-reports') {
    const { verifyFirstInstallReports } = await import('./linux-first-install-reports.mjs');
    return verifyFirstInstallReports(parsed.input);
  }
  const result = parsed.command === 'prepare' ? await prepareFirstInstallCandidate(parsed.input)
    : await inspectFirstInstallCandidate(parsed.input);
  return {
    schemaVersion: 1, kind: 'gjc-first-install-offline-result', operation: parsed.command,
    approval: 'unapproved', rootDispatch: false, liveGuestWrites: false,
    candidate: parsed.command === 'prepare' ? parsed.input.output : parsed.input.candidate,
    commitmentSha256: result.commitmentSha256, copySha256: result.copySha256,
    inventoryWrapperSha256: result.inventoryWrapperSha256,
    sourceCommit: result.sourceCommit, reviewedTreeSha256: result.reviewedTreeSha256,
    release: result.release, template: result.template, policyBinding: result.policyBinding,
    platformBinding: result.platformBinding, declaredRoots: result.declaredRoots,
    subjects: result.subjects, effects: result.effects, closure: result.closure,
    externalInputsRequired: result.externalInputsRequired,
  };
}
function isMain() {
  if (!process.argv[1]) return false;
  try { return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url)); }
  catch { return false; }
}
if (isMain()) {
  try {
    const result = await runFirstInstallOffline(process.argv.slice(2));
    process.stdout.write(Buffer.concat([canonicalJsonBytes(result), Buffer.from('\n')]));
    if (result.status === 'BLOCKED') process.exitCode = 2;
    else if (result.status === 'OBSERVED_FAILURE') process.exitCode = 1;
  } catch (error) {
    const code = typeof error?.code === 'string' && /^FIRST_INSTALL_[A-Z_]+$/.test(error.code)
      ? error.code : 'FIRST_INSTALL_PREPARATION_FAILED';
    const missing = Array.isArray(error?.missing) ? error.missing.filter((item) => typeof item === 'string' && /^[a-z0-9-]{1,80}$/.test(item)) : [];
    const unresolved = Array.isArray(error?.unresolved) ? error.unresolved.filter((item) => item &&
      ['controller', 'system'].includes(item.root) && typeof item.path === 'string' && item.path.length <= 512 &&
      /^[A-Za-z0-9@._/-]+$/.test(item.path) && typeof item.reason === 'string' && /^[a-z0-9-]{1,80}$/.test(item.reason))
      .slice(0, 32).map(({ root, path, reason, offset }) => ({ root, path, reason,
        ...(Number.isSafeInteger(offset) && offset >= 0 ? { offset } : {}) })) : [];
    process.stderr.write(Buffer.concat([canonicalJsonBytes({ schemaVersion: 1, kind: 'gjc-first-install-offline-refusal',
      code, approval: 'unapproved', rootDispatch: false, liveGuestWrites: false,
      partialCandidate: 'may-exist-preserved-no-automatic-cleanup', missing, unresolved }), Buffer.from('\n')]));
    process.exitCode = code === 'FIRST_INSTALL_USAGE' ? 64 : 2;
  }
}
