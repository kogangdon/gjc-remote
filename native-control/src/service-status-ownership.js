import { EventEmitter } from 'node:events';

// Private subscription ledger. Journal before invoking user-visible emitter
// methods: an implementation may install a listener and then throw. Uncertain
// removal retains guards/ownership; it is never a successful retirement.
export function createStatusListenerJournalInternal() {
  const entries = [];
  let retiring = false;
  let removalFailed = false;
  let retired = false;
  let resolve;
  const settled = new Promise((done) => { resolve = done; });
  return Object.freeze({
    listen(emitter, event, listener, intrinsic = false) {
      if (retiring) throw new TypeError('status listener ownership is retiring');
      const target = typeof emitter.addEventListener === 'function';
      entries.push({ emitter, event, listener, target });
      if (target && intrinsic) EventTarget.prototype.addEventListener.call(emitter, event, listener);
      else if (target) emitter.addEventListener(event, listener);
      else if (intrinsic) EventEmitter.prototype.on.call(emitter, event, listener);
      else emitter.on(event, listener);
    },
    retire() {
      if (!retiring) {
        retiring = true;
        setImmediate(() => {
          // Keep error guards until every other subscription is confirmed gone.
          const ordered = [...entries.filter((entry) => entry.event !== 'error'),
            ...entries.filter((entry) => entry.event === 'error')];
          for (const { emitter, event, listener, target } of ordered) {
            if (event === 'error' && removalFailed) break;
            try {
              if (target) emitter.removeEventListener(event, listener);
              else emitter.removeListener(event, listener);
            } catch { removalFailed = true; }
          }
          if (!removalFailed) { retired = true; resolve(); }
        });
      }
      return settled;
    },
    settled,
    get evidence() { return Object.freeze({ retired, removalFailed }); },
  });
}
