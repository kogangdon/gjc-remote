import { loadVerifiedAddon } from "./index.js";
import { provisionInventoryBasesAdapter } from "./inventory.js";

export {
  buildManifest,
  createContainmentLowLevel,
  createInventoryPublisher,
  createInventoryReader,
  createManagementNative,
  createResidualProcessEnumerator,
  createServiceNative,
  validateBuildManifest,
} from "./index.js";
export { createServiceStartupObserver } from "./service-startup-observer.js";
import { createSelfProcessObserverFactory } from "./service-native.js";
import { createServiceBootstrapNative } from "./service-bootstrap-native.js";
export const createSelfProcessObserver = createSelfProcessObserverFactory(createServiceBootstrapNative);

export async function provisionInventoryBases(options) {
  return provisionInventoryBasesAdapter(() => loadVerifiedAddon(), options);
}
