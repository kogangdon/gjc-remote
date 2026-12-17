// One write only. A callback proves local acceptance, not downstream receipt;
// backpressure additionally requires drain. No timeout invents settlement.
export function beginServiceOutputInternal(stream, bytes, { beforeWrite } = {}) {
  const write = stream?.write;
  if (!stream || typeof write !== 'function' || typeof stream.on !== 'function' ||
      typeof stream.removeListener !== 'function' ||
      (beforeWrite !== undefined && typeof beforeWrite !== 'function')) throw new TypeError('invalid service output stream');
  let resolveCompletion, rejectCompletion, resolveOwnership;
  const completion = new Promise((resolve, reject) => {
    resolveCompletion = resolve;
    rejectCompletion = reject;
  });
  const ownershipSettled = new Promise((resolve) => { resolveOwnership = resolve; });
  let invocationFinished = false;
  let writeInvoked = false;
  let writeThrew = false;
  let callbackDone = false;
  let needsDrain = null;
  let drained = false;
  let failed = false;
  let settled = false;
  let scheduled = false;
  let removalAttempted = false;
  let removalFailed = false;
  let retired = false;
  const owned = [];
  const callbackRetired = () => !writeInvoked || callbackDone;
  const logicalReady = () => failed || (callbackDone && needsDrain !== null && (!needsDrain || drained));
  const check = () => {
    if (!invocationFinished || scheduled || !logicalReady() ||
        (settled && (removalAttempted || !callbackRetired()))) return;
    scheduled = true;
    // Keep guards through nextTick errors queued by the invoked callback.
    setImmediate(() => {
      if (!removalAttempted && callbackRetired() && logicalReady()) {
        removalAttempted = true;
        for (let index = owned.length - 1; index >= 0; index -= 1) {
          const [event, listener] = owned[index];
          if (event === 'error' && removalFailed) break;
          try { stream.removeListener(event, listener); } catch { removalFailed = true; }
        }
        if (!removalFailed) { retired = true; resolveOwnership(); }
      }
      if (!settled && logicalReady()) {
        settled = true;
        if (failed) rejectCompletion(new Error('service output failed'));
        else resolveCompletion();
      }
      scheduled = false;
    });
  };
  const onError = () => { failed = true; check(); };
  const onDrain = () => { drained = true; check(); };
  try {
    for (const entry of [['error', onError], ['close', onError], ['drain', onDrain]]) {
      owned.push(entry); // Install-then-throw still belongs to this lease.
      stream.on(...entry);
    }
    if (stream.destroyed || stream.closed || stream.writableEnded) failed = true;
    else if (beforeWrite !== undefined && beforeWrite() !== true) failed = true;
    else {
      // The optional fence reserves this one synchronous write, not EOF or any
      // later grant. No await or unrelated callback separates it from write.
      writeInvoked = true;
      try {
        needsDrain = write.call(stream, bytes, (error) => {
          callbackDone = true;
          if (error) failed = true;
          check();
        }) === false;
      } catch { writeThrew = true; failed = true; }
    }
  } catch { failed = true; }
  invocationFinished = true;
  check();
  return Object.freeze({
    completion,
    ownershipSettled,
    get evidence() {
      return Object.freeze({
        writeInvoked, invocationFinished, callbackObserved: callbackDone,
        callback: !writeInvoked ? 'not-owed' : callbackDone ? 'observed' : writeThrew ? 'uncertain' : 'pending',
        drain: drained ? 'observed' : !writeInvoked || needsDrain === false ? 'not-required' :
          failed ? 'terminal-unavailable' : 'pending',
        listenersRemoved: retired,
        retirement: removalFailed || (writeThrew && !callbackDone) ? 'uncertain' : retired ? 'confirmed' : 'pending',
        removalFailed,
      });
    },
  });
}
