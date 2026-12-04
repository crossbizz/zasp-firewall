export {
  type DetectNextBypassOptions,
  type NextBypassReport,
  detectNextBundlerBypass,
  getNextBypassReport,
} from "./bypass-detection.js";
export {
  type NextConfigLike,
  type NextExternalizationManifest,
  type WebpackCompilerLike,
  type WebpackConfigLike,
  type WebpackContextLike,
  type WebpackExternalEntry,
  type WithZaspFirewallOptions,
  ZASP_EXTERNAL_PACKAGES,
  ZASP_NEXT_MANIFEST_FILE,
  withZaspFirewall,
} from "./config-plugin.js";
export {
  type NextApiResponseLike,
  type NextAppRouteHandler,
  type NextPagesApiHandler,
  type NextRouteContext,
  type WithZaspPagesApiOptions,
  type WithZaspRouteOptions,
  registerZaspNext,
  withZaspPagesApi,
  withZaspRoute,
} from "./handlers.js";
