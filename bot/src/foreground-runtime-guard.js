// This synchronous first import refuses unsupported runtimes before dotenv or
// application imports. It does not authorize a claimed Windows service launch;
// the signed service-bootstrap guard still evaluates immediately afterwards.
import { foregroundRuntimeRefusal } from "./runtime-policy.js";

const refusal = foregroundRuntimeRefusal(process);

if (refusal !== null) {
  console.error(JSON.stringify(refusal));
  process.exit(1);
}

// The only admitted foreground Bun runtime is Windows x64. Service claims
// belong to the next (signed bootstrap) guard, not the checkout dotenv policy.
if (process.versions.bun !== undefined && process.env.GJC_REMOTE_SERVICE_COMPONENT === undefined &&
    Object.keys(process.env).some((key) => /^(?:DOTENV_CONFIG_PATH|DOTENV_CONFIG_OVERRIDE)$/i.test(key))) {
  console.error(JSON.stringify({
    level: "error",
    event: "foreground_dotenv_override_refused",
    error: "Unset DOTENV_CONFIG_PATH and DOTENV_CONFIG_OVERRIDE before starting the Windows foreground bot.",
  }));
  process.exit(1);
}
