import { withZaspFirewall } from "@zasp/firewall/next";

const baseConfig = {
  distDir: process.env.ZASP_NEXT_DIST_DIR || ".next",
  eslint: { ignoreDuringBuilds: true },
  typescript: { ignoreBuildErrors: true },
};

const config =
  process.env.ZASP_SKIP_NEXT_PLUGIN === "1"
    ? baseConfig
    : withZaspFirewall(baseConfig);

export default config;
