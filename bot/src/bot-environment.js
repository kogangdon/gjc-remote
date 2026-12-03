import "./foreground-runtime-guard.js";
export { consumeServiceBootstrapContext } from "@gjc-remote/native-control/service-bootstrap";
import { createRequire } from "node:module";

// Bun can evaluate a static CommonJS side-effect import before the ESM guards.
// Load dotenv synchronously only after both guards have finished evaluating.
createRequire(import.meta.url)("dotenv/config");
