# Claude proxy for personal machines

One portable package runs a local Claude subscription pool and an optional Kitshn gateway. CLIProxyAPI chooses an
available account. Kitshn chooses which machines publish a pool and which prefer another machine before falling back
to their own pool. Each machine authorizes its own accounts; OAuth tokens and application keys stay on that machine.

## Recipe and state

[`recipe.json`](recipe.json) defines binaries, arguments and service supervision across platforms. It contains no
machine IDs, selectors, account names or credentials. It is this package's installer recipe, embedded in the gateway;
it does not require a new Kitshn deployment DSL or a new relay.

| Platform | Core and gateway supervision |
| --- | --- |
| macOS | launchd user agents |
| Linux | systemd user services; requires linger to be enabled for this user |
| Windows | headless Task Scheduler tasks under the signed-in user; logon and 5-minute watchdog |

Kitshn v3's per-machine plugin state (`state` / `state-set` for plugin `claude-proxy`) holds placement:

| Part | Accepted fields |
| --- | --- |
| Shared | `probeIntervalSeconds` (60–300; default 300) |
| Machine | `enabled`, `role`, `listenPort`, `proxyPort`, `preferredMachine` |

Machine state is disabled by default. Roles are `local`, `publish` and `client`. Only a client selects a preferred
machine. Unknown fields, credential fields, shared machine assignments, invalid ports and routing to oneself are
rejected. See [`examples/`](examples/) for generic desired-state parts. Change placement in Kitshn, rather than adding
machine-specific entries to the recipe. Desired state contains no secrets and grants no access.

## Routing and access

- **Publisher:** local Claude clients call its CLIProxyAPI directly. A separate loopback guard exposes the permitted
  Anthropic paths through this machine's Kitshn card of the kind `claude-proxy-endpoint`. Kitshn generates the card ID
  on the first publish. The gateway keeps it in `<dataDir>/kitshn-card-id` and creates a new card only when Kitshn no
  longer has that card.
- **Client:** local Claude clients authenticate to the loopback gateway using this machine's key. After a successful
  `/v1/models` probe, it prefers `http://link/<cardId>/…` (the `cardId` of the preferred machine's
  `claude-proxy-endpoint` peer from `peers`/`reach-changed`, else `claude-proxy-<preferred-machine>`) through Kitshn's
  `link.sock`. It strips the local application key
  before sending the request to the link. When the link is unavailable, it uses the local core.
- **Local:** the gateway uses only its local core.

The gateway connects directly to the kitshn v3 daemon over `plugins.sock` (or `KITSHN_PLUGINS_SOCKET`). Registration
supplies the current link socket or Windows pipe and the peer reach list. Every dial verifies the actual peer's Unix
UID or Windows SID. Unix UID discovery follows Kitshn's `KITSHN_DAEMON_UID`, protected shared/runtime folder, and
own-user precedence.

Registration names kitshn protocol `3.0.0` (`Protocol` in `internal/kitshn/protocol.go`). The running daemon's
answer decides: another minor logs one warning and continues, another major refuses and retries at the normal reconnect
cadence. Update `Protocol` when a kitshn release changes the daemon protocol.

The publisher checks Cloudflare Access identity headers (`cf-access-jwt-assertion`, `cf-access-client-id`,
`cf-access-client-secret`, `cookie`) through the live daemon's `check` request on its endpoint card,
then removes identity headers and injects only its own local core key. Allowed routes are model reads, messages and
token counting. Management, OAuth and other API routes are blocked. A standalone guard cannot bypass authorization.

Publishing creates a card in the tray. The owner must place it and approve access. A private circle should contain
only the intended machine members. The installer does not create grants or move cards. If an old manual exposure
already claims the service, remove that exposure before adopting the provider.

Grant expiry, revocation, daemon disconnect and a silent daemon past its advertised `graceMs` cancel active
publishing streams. Requests that may already have
reached a publisher are never automatically replayed locally. A sudden outage can fail a request before the next
probe, and an interrupted stream must be retried by its caller. A failed socket open before any request is sent can
fall back immediately. Link responses of 403, 502 or 503 select local fallback for the next request while preserving
the original response. Probes use a 60–300 second interval and the `proxy-probe` audit name. A disconnected client also
falls back locally. A disconnected publisher refuses access.

The Kitshn Worker and Cloudflare carry prompt traffic and belong to its trust boundary. Claude OAuth credentials and
proxy application keys do not travel through the link. The gateway does not log bodies, keys, identity headers or
query strings. Protect local data with owner-only permissions; Windows installations need an owner-only ACL.

## Build and install

```sh
go test -race ./...
go vet ./...
go build -o bin/proxy-gateway ./cmd/proxy-gateway
```

`scripts/build-artifact.sh <target> <new-output-dir>` builds the gateway, copies its recipe and extracts the pinned
CLIProxyAPI release after checking its archive against the committed SHA-256 digest. Targets are `darwin-arm64`,
`linux-amd64`, `linux-arm64` and `windows-amd64`. The manual artifact workflow builds these bundles without deploying
them. `CLIPROXY_ARCHIVE_DIR` can supply an already downloaded archive; its checksum is still verified.

The installer adopts an existing local pool. Before installing, prepare this user's data directory with:

- `bin/cli-proxy-api` (`.exe` on Windows), a loopback-only `config.yaml` and its local account authorizations;
- a private `client-key` accepted by that core;
- the installed Kitshn CLI, with this OS user allowed to register a provider.

Run the built gateway as the same user who owns the pool. For example, an initial publisher uses:

```sh
./bin/proxy-gateway -install -kitshn /absolute/path/to/kitshn \
  -data-dir /absolute/path/to/private-proxy-data -role publish
```

A client instead uses `-role client -preferred-machine <publisher-machine-id>`; an independent pool uses `-role local`.
The installer detects the core's port from its existing configuration; `-proxy-port` overrides detection. The gateway
defaults to 8317 for local/client roles and 18318 for publishing. Use `-listen-port` when needed; core and gateway
ports must differ. The data directory defaults to `~/.local/share/t3-claude-proxy` on every platform.

Those role flags seed Kitshn once through compare-and-swap `state-set` (`expectedRev: null`). Existing machine state, including `{}` or a
concurrent owner disable, wins over installation flags. If the daemon is offline or refuses initialization, the
provider retains local fallback and retries on the next connect. Subsequent changes belong in Kitshn. A local `placement-cache.json` allows fallback after a
restart while the daemon is unavailable; it never authorizes a caller.

Installation preserves an existing core service definition, starts a stopped or missing core, backs up the first
gateway service definition, and updates that gateway service. An already-running core stays alive so existing Claude
requests continue. Explicit `-install` enables the persistent services, including a previously disabled core; it
reports that change. On Linux it refuses installation unless `loginctl` already reports `Linger=yes`; it never
changes linger authorization. Versioned gateway executables permit
Windows updates while the old executable runs. Old binaries and private backups remain available for rollback.

The provider updates only user-level Claude `apiKeyHelper` and `env.ANTHROPIC_BASE_URL`, preserving other preferences
and settings symlinks. It keeps the original in `claude-settings.before-provider.json`, outside the repository.
Project settings can override the user-level values. T3 services and settings are not restarted or edited.

`-uninstall -data-dir /absolute/path/to/private-proxy-data` removes the gateway service, restores its first service
backup when present, and restores only the two owned Claude keys from the first settings backup. Later unrelated
preferences survive. The core keeps running; local accounts, keys, backups and versioned executables remain.

The local proxy is a dependency of new Claude turns. If it stops, turns fail until the supervisor restores it.
Disabling placement stops the gateway and points Claude at its independently supervised local core.

For an explicitly configured local-only router, `-config /absolute/path/to/router.json` remains available. See
[`examples/standalone-local.example.json`](examples/standalone-local.example.json). Provider mode is the supported path
for publishing and automatic link discovery.

## Accounts and usage

Authorize each subscription separately on every machine that needs independent fallback. Use the pinned,
loopback-only interactive login helper described under [`third_party/`](third_party/cliproxyapi/README.md); account
credentials are never part of a build or deployment. Do not copy refresh tokens between machines.

T3 Code's existing CLIProxyAPI Usage source reads the local management API and displays each account, plus the pooled
provider limit. Keep management local, use T3's supported settings action or `t3_usage_source_add`, and let its secret
store hold the management key. Do not write T3's userdata files by hand. The publishing guard never exposes management.

When rotating a local client key, add the new core key first, update its private `client-key`, and keep the old core
key until Claude's helper cache has expired and old callers have drained. The gateway reads the current file on each
request; no gateway restart is needed for a key rotation.
