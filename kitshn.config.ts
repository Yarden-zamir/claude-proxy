import { defineApps } from "kitshn";

// One app per machine; an app key is lowercase letters and digits only. `card` is that machine's claude-proxy card
// (kind `claude-proxy-endpoint`): the gateway creates it on its first connect, whatever its role, and keeps its ID in
// `<data dir>/kitshn-card-id`. kitshn sends `claude-proxy.deploy` to the machine that the card is placed on. A `place`
// card does not work: kitshn routes a plugin op only to a card of the plugin's own kinds.
//
// `release` is "latest" (the release that the workflow just published) or a tag `v-<sha12>` to pin or roll back.
// `placement` (optional) replaces that machine's kitshn placement on each deploy; leave it out to keep the map's.
//
// To add a machine (Linux, Windows or macOS): install this gateway there once with `-install`, then add its card ID
// from `<data dir>/kitshn-card-id`. The other machines are listed below as soon as their card IDs are known.
export default defineApps({
  // mac-bbec10
  mac: {
    card: "8be8e13b-212b-4549-824c-1666087fd4d4",
    plugin: { kind: "claude-proxy", config: { release: "latest" } },
  },
  // vps-11ba8f
  // vps: {
  //   card: "<card ID from vps-11ba8f>",
  //   plugin: { kind: "claude-proxy", config: { release: "latest" } },
  // },
  // oracle-vps-08e635
  // oraclevps: {
  //   card: "<card ID from oracle-vps-08e635>",
  //   plugin: { kind: "claude-proxy", config: { release: "latest" } },
  // },
});
