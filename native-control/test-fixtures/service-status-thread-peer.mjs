import { workerData } from 'node:worker_threads';
import { adoptStatusOperationBudget } from '../src/service-status-budget.js';
import { ERROR_MESSAGES } from '../src/service-cli.js';
import { serveServiceStatusThreadOperation } from '../src/service-status-thread-operation.js';

// Inert private lifecycle fixture only. No policy, native loader, images,
// children, services, production clock, admission or native cleanup is used.
const { port, nonce, generation, target, binding, scenario = 'normal' } = workerData;
const correlation = { nonce, generation, target };
const attachBudget = (shared) => adoptStatusOperationBudget({ ...shared, clock: () => shared.t0Ns });
const candidate = (budget, count = 0) => {
  budget.stop('PROTOCOL');
  return { ...correlation,
    receipt: { status: 'refused', operation: 'status', code: 'SERVICE_IO_FAILED',
      message: ERROR_MESSAGES.SERVICE_IO_FAILED, writes: count, ambiguous: count > 0 },
    decision: budget.decision(), writes: { state: 'confirmed', count },
    cleanupConfirmed: count === 0, retirementConfirmed: true,
    commands: { forwarded: 0, settled: 0, succeeded: 0, canceled: 0, nativeUnknown: count > 0 },
  };
};

if (scenario === 'normal') {
  await serveServiceStatusThreadOperation({ port, ...correlation, binding, attachBudget,
    execute: ({ budget }) => candidate(budget) });
} else if (scenario === 'lost-before-ready') {
  port.close();
} else {
  port.once('message', (message) => {
    if (message.type !== 'START') { port.close(); return; }
    const budget = attachBudget({ control: message.control, t0Ns: message.t0Ns, deadlineNs: message.deadlineNs });
    const terminal = candidate(budget, scenario === 'positive-then-malformed' ? 7 : 0);
    if (scenario === 'lost-after-start') {
      port.close();
      return;
    }
    if (scenario === 'throw-after-start') throw new Error('private worker exception path /never/publish');
    if (scenario === 'output-after-start') process.stdout.write('private bootstrap output /never/publish');
    if (scenario === 'stderr-after-start') process.stderr.write('private bootstrap stderr /never/publish');
    if (scenario === 'malformed-terminal') {
      port.postMessage({ type: 'TERMINAL', ...terminal, generation: 'f'.repeat(64) });
    } else {
      port.postMessage({ type: 'TERMINAL', ...terminal });
      if (scenario === 'duplicate-terminal') port.postMessage({ type: 'TERMINAL', ...terminal });
      if (scenario === 'positive-then-malformed') port.postMessage({ type: 'TERMINAL', raw: '/never/publish' });
    }
    if (scenario === 'nonzero-after-terminal') process.exitCode = 3;
    port.close();
  });
  port.postMessage({ type: 'READY', ...correlation });
}
