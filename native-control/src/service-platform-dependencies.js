// Ordinary package composition. A separately measured Linux first-install
// artifact has no checkout addon or Windows host; its static slot can only
// refuse these paths. Request data never selects a loader.
export { createServiceNative } from './index.js';
export async function createDefaultWindowsHostOperation() {
  const { createWindowsHostOperation } = await import('./service-windows-host.js');
  return createWindowsHostOperation();
}
