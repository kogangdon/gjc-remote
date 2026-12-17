#!/usr/bin/env node
import { closeSync, fstatSync } from 'node:fs';
import { constants } from 'node:os';
import { pathToFileURL } from 'node:url';
import {
  beginServiceOutputInternal, createServiceInputGuardInternal, productionLifecycle,
  linuxPackageStatusLifecycleInternal, readBoundedStdin,
} from './service-entrypoint-runtime.js';
import { ERROR_MESSAGES, REQUEST_LIMITS, parseServiceRequest } from './service-cli.js';
import { capabilities } from './capabilities.js';
import { validateNativeAddonContract } from './native-provenance.js';
import { assertControllerNativeExports } from './service-controller-native-provenance.js';
import { serviceStatusNativePolicyBinding } from './service-status-native-policy-binding.js';
import { createServiceNativeFactory } from './service-native.js';
import { runServiceStatusWorkerInternal } from './service-status-worker.js';

// Private producer contract, not a public CLI or a profile selected by request
// JSON: inherited fd3 is the connected control socket; fd5 is the already-pinned
// bridge file and fd6 is the canonical addon. Regular-file checks and CHECK do
// not authenticate either image. The producer must bind authenticated CODE to
// immutable same-object images and qualify the initial/runtime closure before
// invocation: this entrypoint cannot undo code already run.
export async function runStatusWorkerEntrypointInternal({
  nonce,
  stdin = process.stdin,
  stdout = process.stdout,
  lifecycleFactory,
} = {}) {
  const architecture = process.arch;
  const bridgeClose = { attempted: false, explicitlyClosed: false, closeErrno: null };
  const moduleClose = { attempted: false, explicitlyClosed: false, closeErrno: null };
  const canonicalModuleClose = { attempted: false, explicitlyClosed: false, closeErrno: null };
  let report = { computationSettled: false, protocolSettled: false, bridgeClose, moduleClose, canonicalModuleClose };
  let bridge = null;
  let controlOwned = false;
  let libraryOwned = false;
  let canonicalLibraryOwned = false;
  let exitCode = 1;
  let inputGuard = null;
  const closeImage = (fd, record) => {
    record.attempted = true;
    try {
      closeSync(fd);
      record.explicitlyClosed = true;
      record.closeErrno = 0;
    } catch (error) {
      // Node filesystem errno is negative; publish only a known positive errno,
      // never exception text/code/path or a guess from process/protocol state.
      try {
        const errno = Object.getOwnPropertyDescriptor(error, 'errno')?.value;
        if (Number.isSafeInteger(errno) && errno !== 0 && Math.abs(errno) <= 0x7fffffff &&
            Object.values(constants.errno).includes(Math.abs(errno))) record.closeErrno = Math.abs(errno);
      } catch {} // Unknown/non-object throws carry no trustworthy errno.
    }
  };
  const closeModule = () => {
    if (!libraryOwned) return;
    libraryOwned = false; // Consume ownership BEFORE the sole close attempt.
    closeImage(5, moduleClose);
  };
  const closeCanonicalModule = () => {
    if (!canonicalLibraryOwned) return;
    canonicalLibraryOwned = false;
    closeImage(6, canonicalModuleClose);
  };
  const canonicalFailure = () => Object.assign(new Error(ERROR_MESSAGES.SERVICE_IO_FAILED), {
    code: 'SERVICE_IO_FAILED', writes: 0, ambiguous: true,
  });
  const canonicalLifecycleFactory = (context, checkConstruction) => {
    const canonicalModule = { exports: {} };
    try {
      if (!canonicalLibraryOwned) throw canonicalFailure();
      try {
        process.dlopen(canonicalModule, '/proc/self/fd/6');
      } finally {
        closeCanonicalModule();
      }
      if (!canonicalModuleClose.explicitlyClosed) throw canonicalFailure();
      if (serviceStatusNativePolicyBinding === 'g004-controller') {
        if (architecture !== 'x64') throw canonicalFailure();
        assertControllerNativeExports(canonicalModule.exports);
      } else {
        for (const name of capabilities) {
          if (typeof canonicalModule.exports[name] !== 'function') throw canonicalFailure();
        }
        if (!validateNativeAddonContract(canonicalModule.exports.native_control_contract())) throw canonicalFailure();
      }
    } catch {
      // Never copy/mutate loader, capability, contract or close exceptions.
      throw canonicalFailure();
    }
    // This synchronous CHECK remains its own primary (not an I/O failure).
    // No await/import may separate it from native and lifecycle construction.
    checkConstruction();
    let native;
    try {
      native = createServiceNativeFactory(() => canonicalModule.exports)({ roles: context.request.roles });
    } catch {
      throw canonicalFailure();
    }
    const boundContext = { ...context, options: { ...context.options, native } };
    if (lifecycleFactory === undefined) {
      return serviceStatusNativePolicyBinding === 'g004-controller'
        ? linuxPackageStatusLifecycleInternal(boundContext) : productionLifecycle(boundContext);
    }
    if (typeof lifecycleFactory !== 'function') {
      throw Object.assign(new Error(ERROR_MESSAGES.SERVICE_INVALID), { code: 'SERVICE_INVALID', writes: 0, ambiguous: false });
    }
    return lifecycleFactory(boundContext, checkConstruction);
  };
  try {
    if (process.platform !== 'linux' || !['x64', 'arm64'].includes(architecture) ||
        typeof nonce !== 'string' || !/^[0-9a-f]{32}$/.test(nonce) || process.channel) {
      throw new Error('invalid private worker invocation');
    }
    // A missing inherited descriptor must not make us close a runtime-owned
    // epoll/event descriptor. Ownership is accepted only for the fixed types.
    if (!fstatSync(3).isSocket()) throw new Error('invalid private control socket');
    controlOwned = true;
    if (!fstatSync(5).isFile()) throw new Error('invalid private bridge file');
    libraryOwned = true;
    if (!fstatSync(6).isFile()) throw new Error('invalid private canonical file');
    canonicalLibraryOwned = true;
    // stdin is borrowed. The bounded reader releases its own listeners on an
    // early refusal; this separate guard must still handle later errors until
    // actual close AND the sole report have settled. Never destroy/drain stdin.
    if (!stdin || typeof stdin.on !== 'function' || typeof stdin.removeListener !== 'function') {
      throw new Error('invalid private worker input');
    }
    inputGuard = createServiceInputGuardInternal(stdin);
    const input = await readBoundedStdin(stdin, REQUEST_LIMITS.maxBytes);
    if (inputGuard.failed || input.isTTY || input.tooLarge || !input.bytes?.length) {
      throw new Error('invalid private worker input');
    }
    // Complete readable EOF and canonical validation precede even the loader.
    // The core independently validates these same bytes/tuple before CHECK.
    parseServiceRequest(input.bytes, 'status', { platform: 'linux', architecture });
    const module = { exports: {} };
    try {
      process.dlopen(module, '/proc/self/fd/5');
    } finally {
      // Never replace a primary loader failure with an uncertain close error.
      closeModule();
    }
    if (!moduleClose.explicitlyClosed) throw new Error('private module close unresolved');
    // Native createBridge transfers fd3 only on success. Allocation/wrap failure
    // leaves it caller-owned, as specified by the private native constructor.
    bridge = module.exports.createBridge(3, Buffer.from(nonce, 'hex'));
    controlOwned = false;
    const transferredBridge = bridge;
    bridge = null; // The core owns closure even if it fails after its attempt.
    const outcome = await runServiceStatusWorkerInternal({
      bridge: transferredBridge, argv: ['status'],
      input: input.bytes,
      architecture,
      lifecycleFactory: canonicalLifecycleFactory,
    });
    report = {
      computationSettled: outcome.computationSettled,
      protocolSettled: outcome.protocolSettled,
      bridgeClose: outcome.bridgeClose,
      moduleClose,
      canonicalModuleClose,
    };
  } catch {
    // No raw exception, path, request, handle or second service receipt escapes.
  } finally {
    closeCanonicalModule();
    closeModule();
    if (bridge !== null) {
      const ownedBridge = bridge;
      bridge = null;
      bridgeClose.attempted = true;
      try {
        const closed = ownedBridge.close();
        bridgeClose.explicitlyClosed = closed.explicitlyClosed === true;
        bridgeClose.closeErrno = closed.closeErrno;
      } catch {}
    }
    if (controlOwned) {
      controlOwned = false;
      bridgeClose.attempted = true;
      try { closeSync(3); bridgeClose.explicitlyClosed = true; bridgeClose.closeErrno = 0; } catch {}
    }
  }
  // A refused service receipt can still have a completely settled actor.
  // Include finalizer-only closes on INITIAL/CONSTRUCT denial; the F receipt
  // path, not the actor exit status, represents that refusal.
  exitCode = report.computationSettled && report.protocolSettled &&
    report.bridgeClose.explicitlyClosed && report.moduleClose.explicitlyClosed &&
    report.canonicalModuleClose.explicitlyClosed ? 0 : 1;
  let outputLease = null;
  try {
    outputLease = beginServiceOutputInternal(stdout, Buffer.from(`${JSON.stringify(report)}\n`, 'utf8'));
    if (inputGuard) void outputLease.ownershipSettled.then(() => inputGuard.settleOutput()).catch(() => {});
    await outputLease.completion;
  } catch {
    exitCode = 1; // One private report write only, no fallback output.
  } finally {
    if (outputLease === null) inputGuard?.settleOutput();
  }
  return exitCode;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = await runStatusWorkerEntrypointInternal({
    nonce: process.argv.length === 3 ? process.argv[2] : null,
  });
}
