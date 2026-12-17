// Read-only proof consumer. The management observer samples the *target*, not
// the daemon. An equal bracket corroborates this invocation; neither a hash
// nor these timestamps prove global service-manager continuity or admission.
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const KEYS = ['schemaVersion','kind','target','bootId','uid','startedAtBootNs','endedAtBootNs','invocationId',
  'activeEnterMonotonicUsec','loadState','activeState','subState'];
const MAX_SAMPLE_GAP_NS = 5_000_000_000n;
function invalid() { throw Object.assign(new Error('first-install target epoch unavailable or changed'), {code:'FIRST_INSTALL_TARGET_EPOCH_UNCONFIRMED'}); }
function u64(value) {
  if (typeof value !== 'string' || value.length > 20 || !/^[1-9][0-9]*$/.test(value) || BigInt(value) >= 1n << 64n) invalid();
  return BigInt(value);
}
function sample(value, expected) {
  if (!value || Object.getPrototypeOf(value) !== Object.prototype || Reflect.ownKeys(value).length !== KEYS.length ||
      !KEYS.every(k => Object.hasOwn(Object.getOwnPropertyDescriptor(value,k) ?? {},'value'))) invalid();
  if (value.schemaVersion !== 1 || value.kind !== 'gjc-first-install-target-epoch' || value.target !== 'multi-user.target' ||
      !UUID.test(value.bootId) || value.bootId !== expected.bootId || !Number.isSafeInteger(value.uid) || value.uid <= 0 ||
      value.uid !== expected.uid || value.loadState !== 'loaded' || value.activeState !== 'active' || value.subState !== 'active' ||
      typeof value.invocationId !== 'string' || value.invocationId.length !== 32 || /[^a-f0-9]/.test(value.invocationId) ||
      /^0+$/.test(value.invocationId) || u64(value.endedAtBootNs) < u64(value.startedAtBootNs) ||
      u64(value.endedAtBootNs)-u64(value.startedAtBootNs) > MAX_SAMPLE_GAP_NS ||
      u64(value.activeEnterMonotonicUsec)*1000n > u64(value.startedAtBootNs)) invalid();
}
export function validateTargetEpochBracket(pair, expected) {
  if (!pair || Object.keys(pair).length !== 2 || !Object.hasOwn(pair,'before') || !Object.hasOwn(pair,'after')) invalid();
  sample(pair.before,expected); sample(pair.after,expected);
  if (pair.before.invocationId !== pair.after.invocationId || pair.before.activeEnterMonotonicUsec !== pair.after.activeEnterMonotonicUsec ||
      u64(pair.before.endedAtBootNs) > u64(expected.startedAtBootNs) || u64(pair.after.startedAtBootNs) < u64(expected.endedAtBootNs) ||
      u64(expected.startedAtBootNs)-u64(pair.before.endedAtBootNs) > MAX_SAMPLE_GAP_NS ||
      u64(pair.after.startedAtBootNs)-u64(expected.endedAtBootNs) > MAX_SAMPLE_GAP_NS ||
      u64(expected.startedAtBootNs) >= u64(expected.endedAtBootNs)) invalid();
}
