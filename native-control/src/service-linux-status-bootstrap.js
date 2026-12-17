// Fixed entry for the independently qualified installed command's private
// bootstrap Worker. Importing it on the main thread does not create authority.
import { isMainThread, workerData } from 'node:worker_threads';
import { fileURLToPath } from 'node:url';
import { adoptStatusOperationBudget } from './service-status-budget.js';
import { serveServiceStatusThreadOperation } from './service-status-thread-operation.js';
import { executeBoundStatusInternal } from './service-linux-status-execution.js';

if (!isMainThread && process.platform === 'linux' && workerData?.protocol === 1) {
  const { port, nonce, generation, target, binding } = workerData;
  let seed;
  const peer = await serveServiceStatusThreadOperation({ port, nonce, generation, target, binding,
    attachBudget(shared) {
      // Only called on the first validated START. The external deployment
      // boundary already protects this seed, first Node and their loaders;
      // loading it here establishes none of those preconditions.
      const budget = adoptStatusOperationBudget({ clock: () => seed.monotonicNs(), control: shared.control,
        t0Ns: shared.t0Ns, deadlineNs: shared.deadlineNs });
      const module = { exports: {} };
      const path = fileURLToPath(new URL('../build/Release/service-status-bridge.node', import.meta.url));
      // Acquiring an already stopped control needs no clock. Reserve only the
      // initial seed load on this OPEN observation; the first timed checkpoint
      // must still succeed before the worker performs any preparation.
      if (budget.decision().state === 'open') {
        process.dlopen(module, path);
        seed = module.exports;
      }
      return budget;
    },
    execute({ requestBytes, budget }) {
      return executeBoundStatusInternal({ input: requestBytes, nonce, generation, target, binding, seed, budget });
    },
  });
  if (peer.failed || !peer.portClosed || !peer.listenersRetired || (peer.started && !peer.terminalPosted)) process.exitCode = 1;
}
