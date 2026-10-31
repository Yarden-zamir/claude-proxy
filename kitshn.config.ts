import { defineApps } from "kitshn";

// Draft: the native-service Kitshn PR only checks this recipe; it cannot deploy it yet.
// These labels are selectors to be configured by the owner, not grants to run code on the machines.
export default defineApps({
  macproxy: {
    native: {
      runsOn: ["claude-proxy-mac"],
      executable: "bin/cli-proxy-api",
      args: ["-config", "{data}/config.yaml"],
    },
    deploy: [{ on: "push", branch: "main", name: "prod" }],
  },
  macguard: {
    native: {
      runsOn: ["claude-proxy-mac"],
      executable: "bin/proxy-gateway",
      args: ["-config", "{data}/gateway.json"],
      site: { port: 18318 },
    },
    needs: { apps: ["macproxy"] },
    deploy: [{ on: "push", branch: "main", name: "prod", startsIn: "Claude proxy" }],
  },
  vpsproxy: {
    native: {
      runsOn: ["claude-proxy-vps"],
      executable: "bin/cli-proxy-api",
      args: ["-config", "{data}/config.yaml"],
    },
    deploy: [{ on: "push", branch: "main", name: "prod" }],
  },
  vpsrouter: {
    native: {
      runsOn: ["claude-proxy-vps"],
      executable: "bin/proxy-gateway",
      args: ["-config", "{data}/gateway.json"],
    },
    needs: { apps: ["vpsproxy"] },
    deploy: [{ on: "push", branch: "main", name: "prod" }],
  },
  oracleproxy: {
    native: {
      runsOn: ["claude-proxy-oracle"],
      executable: "bin/cli-proxy-api",
      args: ["-config", "{data}/config.yaml"],
    },
    deploy: [{ on: "push", branch: "main", name: "prod" }],
  },
  oraclerouter: {
    native: {
      runsOn: ["claude-proxy-oracle"],
      executable: "bin/proxy-gateway",
      args: ["-config", "{data}/gateway.json"],
    },
    needs: { apps: ["oracleproxy"] },
    deploy: [{ on: "push", branch: "main", name: "prod" }],
  },
  winproxy: {
    native: {
      runsOn: ["claude-proxy-windows"],
      executable: "bin/cli-proxy-api.exe",
      args: ["-config", "{data}/config.yaml"],
    },
    deploy: [{ on: "push", branch: "main", name: "prod" }],
  },
  winrouter: {
    native: {
      runsOn: ["claude-proxy-windows"],
      executable: "bin/proxy-gateway.exe",
      args: ["-config", "{data}/gateway.json"],
    },
    needs: { apps: ["winproxy"] },
    deploy: [{ on: "push", branch: "main", name: "prod" }],
  },
});
