// Copied verbatim into the Linux first-install artifact. Linux install and
// status receive their verified native facades from the admitted generation;
// there is deliberately no checkout or Windows loader in this module.
function unsupported() {
  throw Object.assign(new Error('service operation is not supported by this host'), {
    code: 'SERVICE_UNSUPPORTED', writes: 0, ambiguous: false,
  });
}
export { unsupported as createServiceNative, unsupported as createDefaultWindowsHostOperation };
