export async function register() {
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const { registerZaspNext } = await import("@zasp/firewall/next");
    registerZaspNext({
      cwd: process.cwd(),
      distDir: process.env.ZASP_NEXT_DIST_DIR || ".next",
    });
  }
}
