// Inert package-composition slot for the Linux x64 bot install, status, uninstall and recover.
// It has the contract of service-linux-successor-installation.js: only a
// reviewed copy replaces this null with a synchronous zero-argument function
// that returns a frozen { binding, acquire } for one operation and one request.
// Nothing in the environment, argv, stdin or the request selects it.
//
// A copy composes service-linux-bot-host.js and must supply every authority of
// that host itself: the native facade, createLinuxBotInvoke() and, for an install,
// createLinuxBotPreflight() with the SHA-256 of the reviewed runtime. None of this
// has run with the real bot on a host yet, so no copy may be shipped.
export const linuxBotInstallation = null;
