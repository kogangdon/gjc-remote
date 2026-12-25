// Controller side of the observer channel. One helper process carries one
// connection for this controller's whole life. Every request is sent once: after
// a refusal, a lost answer or a helper exit its outcome is unknown, so the link
// closes and nothing is sent again. It holds no observer or registry key.
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { canonicalJsonBytes, parseCanonicalJsonBytes } from '@gjc-remote/shared/strict-json';

export const LINUX_SUCCESSOR_OBSERVER_LINK_LIMITS = Object.freeze({ retireMs: 180_000, retryMs: 1_000 });

const FRAME = Object.freeze({ maxBytes: 64 * 1024, maxDepth: 48, maxNodes: 500_000 });
const STREAMED = Object.freeze({
  sampleFence: Object.freeze({ maxBytes: 20 << 20, maxDepth: 48, maxNodes: 500_000 }),
  readChain: Object.freeze({ maxBytes: 256 << 20, maxDepth: 48, maxNodes: 10_000_000 }),
});
const JOURNAL = Object.freeze({ maxBytes: 16 << 20, maxDepth: 48, maxNodes: 500_000 });

function check(condition) {
  if (!condition) throw new Error('observer link');
}

function unknownOutcome() {
  return Object.assign(new Error('Linux successor observer link refused'), {
    code: 'SERVICE_PENDING', writes: 0, ambiguous: true,
  });
}

/**
 * `helper` is the spawned IPC client, `binding` the transaction ID, nonce and
 * plan digest of this controller's credential, and `readJournal` the locked
 * session's reader. The observer cannot open CONTROL, so `retire` carries the
 * published head and the last four entries.
 */
export function createLinuxSuccessorObserverLink({ helper, binding, readJournal,
  now = () => performance.now(), wait = delay }) {
  const { transactionId, transactionNonce, planBindingSha256 } = binding;
  const lines = createInterface({ input: helper.stdout })[Symbol.asyncIterator]();
  const exited = once(helper, 'exit').catch(() => {});
  helper.stdin.on('error', () => {});
  let sequence = 0;
  let closed = false;
  let queue = Promise.resolve();

  // Only a request in flight keeps this process alive. A refused controller must
  // exit by itself: the observer retires a predecessor only after its exit row.
  function hold(method) {
    for (const handle of [helper, helper.stdin, helper.stdout]) handle[method]?.();
  }
  hold('unref');

  async function receive(operation) {
    const { value, done } = await lines.next();
    check(!done);
    const { schemaVersion, sequence: answered, operation: named, transactionId: id, transactionNonce: nonce,
      planBindingSha256: plan, ...payload } = parseCanonicalJsonBytes(Buffer.from(value), FRAME);
    check(schemaVersion === 1 && answered === sequence && named === operation && id === transactionId &&
      nonce === transactionNonce && plan === planBindingSha256);
    return payload;
  }

  async function receiveStream(operation) {
    const parts = [];
    const hash = createHash('sha256');
    let offset = 0;
    let first = null;
    do {
      const frame = await receive(operation);
      first ??= frame;
      check(frame.part === parts.length && frame.offset === offset && frame.totalBytes === first.totalBytes &&
        frame.sha256 === first.sha256 && Number.isSafeInteger(frame.totalBytes) && frame.totalBytes > 0 &&
        frame.totalBytes <= STREAMED[operation].maxBytes && typeof frame.chunk === 'string');
      const bytes = Buffer.from(frame.chunk, 'base64');
      check(bytes.length > 0 && offset + bytes.length <= frame.totalBytes);
      hash.update(bytes);
      parts.push(bytes);
      offset += bytes.length;
    } while (offset < first.totalBytes);
    check(hash.digest('hex') === first.sha256);
    return parseCanonicalJsonBytes(Buffer.concat(parts), STREAMED[operation]);
  }

  function request(operation, body) {
    const result = queue.then(async () => {
      hold('ref');
      try {
        check(!closed);
        sequence += 1;
        helper.stdin.write(Buffer.concat([canonicalJsonBytes({ schemaVersion: 1, sequence, operation, transactionId,
          transactionNonce, planBindingSha256, body }, FRAME), Buffer.from('\n')]));
        if (Object.hasOwn(STREAMED, operation)) return await receiveStream(operation);
        const payload = await receive(operation);
        check(Reflect.ownKeys(payload).length === 1 && Object.hasOwn(payload, 'body'));
        return payload.body;
      } catch {
        closed = true;
        helper.stdin.end();
        throw unknownOutcome();
      } finally { hold('unref'); }
    });
    queue = result.catch(() => {});
    return result;
  }

  // The observer answers `waiting-for-quiet` without sending anything to the
  // registry, so only that answer may be asked for again.
  async function retire({ stopCommitment }) {
    const deadline = now() + LINUX_SUCCESSOR_OBSERVER_LINK_LIMITS.retireMs;
    const { head, entries, pending } = readJournal();
    if (pending !== null || entries.length < 4) throw unknownOutcome();
    const parse = ({ bytes }) => parseCanonicalJsonBytes(bytes, JOURNAL);
    const journal = { head: parse(head), tail: entries.slice(-4).map(parse), pending: null };
    for (;;) {
      const answer = await request('retire', { stopCommitment, journal });
      if (answer?.pending !== true || answer.retryable !== true || now() >= deadline) return answer;
      await wait(LINUX_SUCCESSOR_OBSERVER_LINK_LIMITS.retryMs);
    }
  }

  return Object.freeze({
    observerLink: Object.freeze({ recordStop: (body) => request('recordStop', body), retire }),
    observer: Object.freeze({ sampleFence: () => request('sampleFence', {}) }),
    readChain: () => request('readChain', {}),
    stepFence: (body) => request('stepFence', body),
    checkpoint: (body) => request('checkpoint', body),
    commitHandover: (body) => request('commitHandover', body),
    publicationRevalidation: (body) => request('publicationRevalidation', body),
    async close() {
      closed = true;
      hold('ref');
      helper.stdin.end();
      await exited;
    },
  });
}
