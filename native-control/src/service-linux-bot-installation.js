// Inert package-composition slot for the Linux x64 bot install and uninstall.
// It has the contract of service-linux-successor-installation.js: only a
// reviewed copy replaces this null with a synchronous zero-argument function
// that returns a frozen { binding, acquire } for one operation and one request.
// Nothing in the environment, argv, stdin or the request selects it.
//
// A copy composes service-linux-bot-host.js and must supply every authority of
// that host itself. The bot unit's systemd values, its readiness evidence and
// its compatibility check are not qualified on a real host yet, so no copy may
// be shipped.
export const linuxBotInstallation = null;
