# Claude proxy for personal machines

This repository is being prepared to manage an existing CLIProxyAPI installation on a Mac, two Linux VPSs, and a
Windows machine. Credentials, OAuth tokens, private configuration files, and API keys belong on each machine, not in
this repository. The existing installed services have not been replaced by this project.

**Status: work in progress.** The Kitshn relay and the native-service recipe needed to deploy this project are not
implemented yet. The draft `kitshn.config.ts` describes one proxy and one gateway per machine, but the current Kitshn
release does not accept native recipes. The proposed Kitshn change accepts the shape only for checking and refuses all
native deploys. Do not activate a deployment until the lifecycle exists and is tested with a harmless local service.
The examples are not production configuration files.

## Components

- **CLIProxyAPI** maintains the locally authorized Claude accounts and selects an available account. Each machine
  that must operate independently needs its own sign-ins; never copy OAuth refresh tokens between machines.
- **proxy-gateway guard** forwards only the Anthropic API paths used here to a local CLIProxyAPI, while removing
  Cloudflare Access credentials and untrusted forwarding headers.
- **proxy-gateway router** authenticates callers with a local key, prefers a healthy Kitshn link to the Mac, and
  directs requests to a local CLIProxyAPI when the health check fails or the link cannot open before the request is
  sent. It never intentionally replays a request after it might have reached the Mac. If the Mac goes away while the
  local link is still open, a request may fail before the next health probe detects it. An interrupted stream ends with
  an error and cannot resume on a different account or machine.

The gateway listens on a loopback IP only. Its Kitshn link uses a Unix socket on macOS and Linux. On Windows it checks
the control pipe and the current link pipe belong to its own Windows account before sending a request. Windows link
discovery depends on the draft Kitshn change and the relay is not implemented yet, so use local-only mode for now.
A `view` grant on the live-site card permits HTTP requests, including POSTs. The guard limits the routes it forwards;
it does not make those POSTs read-only.

On Linux and macOS the gateway checks that the connected Unix-socket peer has the configured Kitshn daemon user ID
before sending it a key. Another process running as that same OS user is inside the same trust boundary. The signed
Kitshn relay is still unfinished, so the primary route must not be enabled yet.

The Kitshn Worker and Cloudflare can see data that passes through the planned relay, including prompt content and the
proxy's client key. Claude account OAuth credentials stay on the machine running that proxy. The gateway does not log
request bodies, keys, authorization headers, or query strings.

## Build and verify

```sh
go test -race ./...
go build -o bin/proxy-gateway ./cmd/proxy-gateway
```

`scripts/build-artifact.sh <target> <new-output-dir>` builds a gateway and extracts the pinned upstream proxy for
`darwin-arm64`, `linux-amd64`, `linux-arm64`, or `windows-amd64`. It checks the upstream archive against the committed
SHA-256 digest before extracting just the binary. The manual GitHub workflow builds the same platform artifacts; it
does not deploy or start them. Supplying `CLIPROXY_ARCHIVE_DIR` allows a previously downloaded, still-verified archive.

`proxy-gateway -config /absolute/path/to/config.json` reads a local configuration. The files under `examples/` show
the shapes for a Mac guard, a Linux router, and Windows local-only and future linked routers; copy and adapt them outside
the repo.
When Kitshn eventually provides `KITSHN_DATA_DIR`, omitting `-config` selects `gateway.json` in that directory.
On macOS and Linux, the router refuses a client-key file readable by other users. On Windows, protect the data folder
and key with an appropriate user-only ACL; the gateway does not currently verify Windows ACLs. Never put a real key
in a configuration file, command argument, GitHub Actions log, or git history.

The official upstream release and the small loopback-only Claude sign-in patch are pinned under `third_party/`. The
patched helper is for interactive login; the official release's Claude callback otherwise listens on every interface.
Do not log in or activate a new service during a build or test.

## Next work

Implement Kitshn's signed machine-to-machine relay and the native-service lifecycle with a clear, owner-controlled OS
user on each machine. Then connect verified platform artifacts to a deployment workflow, validate the route,
streaming, revocation and failure behavior with synthetic services, and adopt existing installations without
overwriting their credentials. The Kitshn daemon and the current proxy run as different users on one VPS, so running
repo code as the daemon user is not an automatic substitute for managing the proxy user's service.
