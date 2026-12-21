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

- **Every machine** keeps one Kitshn card with the `external:claude-proxy` capability, whatever its role. Its `status` is
  `online` while it publishes, else its role, or `stopped` when disabled. Kitshn generates the card ID on the first
  connect. The gateway keeps it in `<dataDir>/kitshn-card-id` and creates a new card only when Kitshn no longer has that
  card. Deploys reach the machine through this card.
- **Publisher:** local Claude clients call its CLIProxyAPI directly. A separate loopback guard exposes the permitted
  Anthropic paths through the machine's card.
- **Client:** local Claude clients authenticate to the loopback gateway using this machine's key in `x-api-key`. The
  gateway ignores and removes the caller's own claude.ai login in `Authorization`. After a successful `/v1/models`
  probe, it prefers `http://link/<cardId>/…` (the `cardId` of the preferred machine's `external:claude-proxy` peer from
  `peers`/`reach-changed`) through Kitshn's `link.sock`. It strips the local
  application key before sending the request to the link. When the peer or link is unavailable, it uses the local core.
- **Local:** the gateway uses only its local core.

The gateway connects directly to the kitshn v3 daemon over `plugins.sock` (or `KITSHN_PLUGINS_SOCKET`). Registration
supplies the current link socket or Windows pipe and the peer reach list. Every dial verifies the actual peer's Unix
UID or Windows SID. Unix UID discovery follows Kitshn's `KITSHN_DAEMON_UID`, protected shared/runtime folder, and
own-user precedence.

Registration names kitshn protocol `4.8.0` (`Protocol` in `internal/kitshn/protocol.go`). The running daemon's
answer decides: another minor logs one warning and continues, another major refuses and retries at the normal reconnect
cadence. Update `Protocol` when a kitshn release changes the daemon protocol.

The publisher checks Cloudflare Access identity headers (`cf-access-jwt-assertion`, `cf-access-client-id`,
`cf-access-client-secret`, `cookie`) through the live daemon's `check` request on its endpoint card,
then removes identity headers and injects only its own local core key. Allowed routes are model reads, messages and
token counting. Management, OAuth and other API routes are blocked. A standalone guard cannot bypass authorization.

Publishing creates a card in the tray. The owner must place it and approve access. A private circle should contain
only the intended machine members. The installer does not create grants or move cards. If an old manual exposure
already claims the service, remove that exposure before adopting the provider.

A denied recheck, daemon disconnect or the five-minute grant timeout cancels an active guarded stream. Requests that may already have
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
them. `CLIPROXY_ARCHIVE_DIR` can supply an already downloaded archive; its checksum is still verified. Gateway updates
after installation come from [automatic deploys](#automatic-deploys).

The installer adopts an existing local pool. Before installing, prepare this user's data directory with:

- `bin/cli-proxy-api` (`.exe` on Windows), a loopback-only `config.yaml` and its local account authorizations;
- in that `config.yaml`, `upstream.claude.header-defaults.native-entrypoints: ["t3-code"]`. Without it, the core
  treats T3 Code sessions as an unknown client and replaces their Claude Code version with its pinned version;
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

The provider owns only these user-level Claude settings: `env.ANTHROPIC_BASE_URL`, the `x-api-key` line of
`env.ANTHROPIC_CUSTOM_HEADERS`, and the absence of `apiKeyHelper`. It keeps other preferences, other header lines and
settings symlinks. Claude Code keeps its claude.ai login, so claude.ai connectors still load. An `apiKeyHelper`,
`ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` replaces that login and turns the connectors off. The settings file holds
a copy of the client key, so do not commit it to a dotfiles repository. The provider keeps the original settings in
`claude-settings.before-provider.json`, outside the repository.
Project settings can override the user-level values. T3 services and settings are not restarted or edited.

`-uninstall -data-dir /absolute/path/to/private-proxy-data` removes the gateway service, restores its first service
backup when present, and restores only the owned Claude settings from the first settings backup. Later unrelated
preferences survive. The core keeps running; local accounts, keys, backups and versioned executables remain.

The local proxy is a dependency of new Claude turns. If it stops, turns fail until the supervisor restores it.
Disabling placement stops the gateway and points Claude at its independently supervised local core.

For an explicitly configured local-only router, `-config /absolute/path/to/router.json` remains available. See
[`examples/standalone-local.example.json`](examples/standalone-local.example.json). Provider mode is the supported path
for publishing and automatic link discovery.

## Automatic deploys

Each push to `main` runs [`deploy.yml`](.github/workflows/deploy.yml): tests, a gateway build for `darwin-arm64`,
`linux-amd64`, `linux-arm64` and `windows-amd64`, and the GitHub Release `v-<sha12>` with `SHA256SUMS.txt`, marked as
the latest. Then the kitshn deploy workflow calls `claude-proxy.deploy` on each card in
[`kitshn.recipe.ts`](kitshn.recipe.ts).

On each machine, the gateway:

1. checks that the card is its own and that it runs from `<dataDir>/bin`, where its service starts it;
2. reads the release from `api.github.com/repos/Yarden-zamir/claude-proxy/releases` only (using `env.RELEASE_TOKEN` if
   set for private forks), and refuses any other asset address or a redirect away from GitHub;
3. checks the binary of its platform against `SHA256SUMS.txt`. When the running binary already matches, it stops here;
4. runs the new binary with `-version`, so a binary that cannot start here is never installed;
5. renames the running binary to `<name>.previous` and puts the new one at its path;
6. writes `placement`, when the config sets one. If kitshn refuses it, the previous binary goes back;
7. answers kitshn, then exits with code 75. launchd, systemd (`Restart=on-failure`) or Task Scheduler (restart on
   failure, and the 5-minute watchdog) starts the new binary. On Windows the restart can take 1 to 5 minutes.

The whole deploy has 8 minutes, so it ends before kitshn's 10-minute op timeout. Any failed check leaves the machine as
it was. To roll back, set `release` to an older `v-<sha12>` tag in `kitshn.recipe.ts`, or move `<name>.previous` back by
hand. A restart ends open streams through the gateway: publishing streams on a `publish` machine, and local Claude
streams on a `client` or `local` machine. Their callers retry.
The deploy never touches CLIProxyAPI: the core stays under its own service and keeps its streams.

Setup, once:

- If you run a private fork, set the GitHub secret `KITSHN_RELEASE_TOKEN` to a fine-grained token with read-only
  Contents access to that repository. Public releases need no token.
- Install a build with `claude-proxy.deploy` on each machine with `-install`. An older gateway registers no op, so
  kitshn cannot reach it.
- Add each machine's card ID from `<dataDir>/kitshn-card-id` to `kitshn.recipe.ts`, and give this repository `control`
  on those cards. The first deploy asks the owner if it has no grant yet.

Optional `placement` in an app's `config` (the machine fields above) replaces that machine's placement in Kitshn on each
deploy. Without it, the placement in Kitshn stays as it is. Shared settings such as `probeIntervalSeconds` stay in
Kitshn.

## Managed accounts

On kitshn protocol 4.6 or later, add `accounts` to the machine’s `external:claude-proxy` card. Use
`accounts.configure` with the `claude` slot (and any optional additional slots), `loginOp: "claude-proxy.login"` and
`authOrigins` drawn from `https://claude.ai` and `https://auth.openai.com`. The map opens a guided Session for
`accounts.login` (Claude callback or Codex device code). `accounts.logout` calls `claude-proxy.logout` and deletes
local auth files while keeping the slot tracked as logged out. Both require control of the card. Sign-in also requires
a fresh passkey.

Use `claude` and `codex` for the unbound provider pools. Named slots such as `claude_work` track the files
created or updated by their own logins in private `account-slots.json`. Pool logout leaves those files alone.
The gateway skips symlinks in `auth-dir` and refuses a symlink as the directory itself. Before guided Claude sign-in, install the
[loopback-patched helper](third_party/cliproxyapi/README.md) as the local `bin/cli-proxy-api` executable.

A local caller can send `X-Kitshn-Attest` for audience `accounts:<cardId>` (with optional
`X-Kitshn-Account-Slot: claude`). The router and publisher require a daemon `check` for
`accounts.use.claude` at level `use` and refuse any non-`claude` slot header, because the gateway proxies Anthropic
routes to the machine’s local Claude pool and cannot pin spend to a named or non-Claude account. A rejected attestation
cannot fall back to a key or Cloudflare Access. Both gateways strip caller credentials and use the local core, even on
a client with a preferred peer. Only grant `accounts.use.claude` to callers trusted to spend that machine’s Claude pool.

The gateway checks local health every minute and after account changes. It sends changed `card-issue` lists
for logged-out, expiring, stale or broken accounts and an unreachable core. Expired access tokens wait through
a 10-minute grace window from first observation as `accounts.expiring` (warning) so background refresh after sleep does
not page immediately, then escalate to `accounts.logged_out` (critical). Without `accounts` it reports
`claude-proxy.pool_empty` for an empty Claude pool and retries account reporting when grants change. Health details
omit filenames, email addresses and tokens.

## Local sign-in and usage

Authorize each subscription separately on every machine that needs independent fallback. Use the pinned,
loopback-only interactive login helper described under [`third_party/`](third_party/cliproxyapi/README.md); account
credentials are never part of a build or deployment. Do not copy refresh tokens between machines.

T3 Code's existing CLIProxyAPI Usage source reads the local management API and displays each account, plus the pooled
provider limit. Keep management local, use T3's supported settings action or `t3_usage_source_add`, and let its secret
store hold the management key. Do not write T3's userdata files by hand. The publishing guard never exposes management.

When rotating a local client key, add the new core key first, update its private `client-key`, and restart the
gateway service so that it writes the new key into the Claude settings. On `publish` and disabled machines (where
Claude calls the core directly), keeping the old core key lets running Claude sessions drain until they restart. On
`local` and `client` machines, the gateway checks only the current `client-key` file on each request, so running
sessions get `401` until they restart and new sessions need the gateway restarted to pick up the updated settings.
