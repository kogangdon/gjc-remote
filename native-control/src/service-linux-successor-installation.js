// Independent, inert package-composition slot for the private Linux x64 daemon
// successor operations (update, rollback, uninstall, recover). Only a reviewed,
// staged management copy replaces this null with a synchronous zero-argument
// function returning a frozen { binding, acquire }. Neither environment, argv,
// stdin nor a request field selects it; the entrypoint compares the inert
// binding with the operation and the whole canonical request before it
// consumes the one acquisition.
//
// What a staged copy owes, because the entrypoint does not do it:
// - the selector runs for every root daemon update, rollback, uninstall and
//   recover, also one bound to another request, so it consumes nothing and
//   does not throw for a request it was not issued for;
// - acquire returns null only when it consumed nothing; after consuming it
//   returns a frozen object with exactly the one operation method, or throws;
// - the entrypoint has no once-per-process latch and checks no process
//   environment: the copy enforces its own single use and its own argv,
//   environment, executable and working-directory rules;
// - the facade receives the validated request only. It gets no abort signal
//   and the CLI inspects no cleanup evidence after a success.
export const linuxSuccessorInstallation = null;
