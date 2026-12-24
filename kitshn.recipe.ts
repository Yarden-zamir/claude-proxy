import { defineApps, plugin } from "kitshn";

// One app per machine; an app key is lowercase letters and digits only. `card` is that machine's claude-proxy card
// (capability `external:claude-proxy`): the gateway creates it on its first connect, whatever its role, and keeps its ID in
// `<data dir>/kitshn-card-id`. kitshn sends `claude-proxy.deploy` to the machine that the card is placed on. A `place`
// card does not work: kitshn routes a plugin op only to a card with that plugin’s capability.
//
// `release` is "latest" (the release that the workflow just published) or a tag `v-<sha12>` to pin or roll back.
// `placement` (optional) replaces that machine's kitshn placement on each deploy; leave it out to keep the map's.
//
// To add a machine (Linux, Windows or macOS): install this gateway there once with `-install`, then add its card ID
// from `<data dir>/kitshn-card-id`.
// Oracle VPS takes this release first. The others stay on the one before it until it has proved itself there.
const before = "v-0a70e9b7b6bd";
export default defineApps({
  mac: plugin("claude-proxy", { release: before }, { card: "8be8e13b-212b-4549-824c-1666087fd4d4" }),
  bigmac: plugin("claude-proxy", { release: before }, { card: "fa657a76-9d59-488e-af1d-6a9dc1aa77bd" }),
  vps: plugin("claude-proxy", { release: before }, { card: "fa9ca77e-53c2-4aa7-a6b9-84d1309c292b" }),
  oraclevps: plugin("claude-proxy", { release: "latest" }, { card: "257343d5-032c-4511-b360-8e7f8e037c09" }),
  qlikvps: plugin("claude-proxy", { release: before }, { card: "f80a0f22-b4a9-4c1d-84c0-62adb6c94c78" }),
});
