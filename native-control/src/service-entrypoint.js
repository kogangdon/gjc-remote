#!/usr/bin/env node
import { EXIT_CODES, runServiceEntrypoint } from './service-entrypoint-runtime.js';

const abort = new AbortController();
const interrupt = () => abort.abort('SIGINT');
const terminate = () => abort.abort('SIGTERM');
process.on('SIGINT', interrupt);
process.on('SIGTERM', terminate);
try {
  const result = await runServiceEntrypoint({ processSignal: abort.signal });
  process.exitCode = result.exitCode;
} catch {
  // Delivery may have started. Never append a second receipt.
  process.exitCode = EXIT_CODES.refused;
} finally {
  process.removeListener('SIGINT', interrupt);
  process.removeListener('SIGTERM', terminate);
}
