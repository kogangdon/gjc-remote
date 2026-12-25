import { types } from 'node:util';
import { canonicalJsonBytes, canonicalJsonHash, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';
import { serviceKeyForTarget, validateServiceLifecycleRequest } from '@gjc-remote/shared/service-lifecycle-envelope';
import { nextLinuxSuccessorStep } from '../../scripts/linux-successor-journal.mjs';
import { verifyLinuxSuccessorEvidence } from '../../scripts/linux-successor-evidence.mjs';

const limits = { maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500000 };
const typedArray = Object.getPrototypeOf(Uint8Array.prototype);
const bufferOf = Object.getOwnPropertyDescriptor(typedArray, 'buffer').get;
const lengthOf = Object.getOwnPropertyDescriptor(typedArray, 'byteLength').get;

function check(condition) {
  if (!condition) throw new Error('invalid recovery boundary');
}

function field(value, key) {
  check(value !== null && typeof value === 'object' && !types.isProxy(value));
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  check(descriptor?.enumerable && Object.hasOwn(descriptor, 'value'));
  return descriptor.value;
}

function copy(value) {
  check(!types.isProxy(value) && Buffer.isBuffer(value) && !types.isSharedArrayBuffer(bufferOf.call(value)));
  const length = lengthOf.call(value);
  check(length > 0 && length <= limits.maxBytes);
  const bytes = Buffer.alloc(length);
  bytes.set(value);
  return bytes;
}

// Match the whole protected prefix, not just its last transaction ID. The
// session reader separates the pending file from the published entries.
function compareControl(control, document) {
  const { anchor, head, entries } = document;
  const initial = anchor.snapshot.journalEntries;
  const files = field(control, 'entries');
  check(field(control, 'pending') === null && !types.isProxy(files) && Array.isArray(files) &&
    files.length === initial.length + entries.length &&
    copy(field(field(control, 'head'), 'bytes')).equals(canonicalJsonBytes(head, limits)));
  for (let i = 0; i < files.length; i++) {
    const expected = i < initial.length ? initial[i].value : entries[i - initial.length];
    const file = field(files, i);
    check(field(file, 'sequence') === i + 1 && copy(field(file, 'bytes')).equals(canonicalJsonBytes(expected, limits)));
  }
}

// No native/session opener or writer. Run against the read-only snapshot before
// opening a recovery session and repeat with a fresh read under its locks.
// The original delegation bytes come from the administrator, not the CLI. Its
// digest commits the stop choice before update. Require the separately retained
// G1 marker digest from the startup-witness-checked anchor assembly, not a
// digest extracted from the checkpoint. This check cannot authenticate
// or spend a new delegation, prove retirement, or grant permission to resume.
export function inspectLinuxSuccessorRecoveryBoundary(input) {
  try {
    const checkpoint = field(input, 'checkpoint');
    const records = field(input, 'records');
    const request = parseCanonicalJsonBytes(copy(field(input, 'requestBytes')), limits);
    validateServiceLifecycleRequest('recover', request, { platform: 'linux', architecture: 'x64' });
    check(request.acceptServiceDisruption === true);
    const original = parseCanonicalJsonBytes(copy(field(input, 'originalDelegationBytes')), limits);
    const point = original.stopPoint;
    check(original.operation === 'update' && (point === 'R1' || point === 'R2') && point === field(checkpoint, 'point'));
    const journal = field(checkpoint, 'journal');
    const document = copy(field(journal, 'document'));
    const retained = copy(field(journal, 'retained'));
    const next = nextLinuxSuccessorStep(document, retained);
    check(next?.operation === 'update' && next.substep === 'intent' &&
      next.action === (point === 'R1' ? 'commit-floor' : 'prove-quiescence'));
    const parsed = parseCanonicalJsonBytes(document, limits);
    const { anchor, entries } = parsed;
    const last = entries.at(-1);
    check(last.plan.authorityFingerprint === canonicalJsonHash(original, limits) &&
      original.transactionId === last.transactionId && original.transactionNonce === last.transactionNonce &&
      original.anchorFingerprint === last.anchorFingerprint &&
      anchor.machine === field(input, 'machine') && anchor.boot === field(input, 'boot') &&
      serviceKeyForTarget(request.target) === last.serviceKey &&
      canonicalJsonHash(request.roles) === canonicalJsonHash(anchor.installation.roles) &&
      request.expected.transactionId === last.transactionId &&
      request.expected.journalFingerprint === last.transactionFingerprint &&
      (!Object.hasOwn(request.expected, 'applicationSequenceFloor') || request.expected.applicationSequenceFloor === last.floor));
    compareControl(field(input, 'control'), parsed);
    const result = verifyLinuxSuccessorEvidence({ records, headSha256: field(input, 'headSha256'), journal: { document, retained },
      checkpoint, recoveryDelegationSha256: null });
    const sampler = field(input, 'sampler');
    check(result.assurance === 'checkpoint-only' && result.checkpoint.point === point &&
      canonicalJsonHash(records[2]) === field(input, 'verifiedG1MarkerSha256') &&
      records[0].sampler.pid === field(sampler, 'pid') && records[0].sampler.startTicks === field(sampler, 'startTicks'));
    return Object.freeze({ scope: 'checkpoint-only', point, next, headFingerprint: result.checkpoint.headFingerprint, writes: 0 });
  } catch {
    throw Object.assign(new Error('Linux successor recovery boundary refused'), {
      code: 'SERVICE_PENDING', writes: 0, ambiguous: false,
    });
  }
}
