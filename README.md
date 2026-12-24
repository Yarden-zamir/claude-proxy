# Claude proxy for personal machines

One local address for your model subscriptions. Sign in to several accounts of a provider, and
[CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) moves to the next one when an account reaches its limit.
[kitshn](https://github.com/Yarden-zamir/kitshn) shows the accounts of each machine, signs them in and out, and
installs updates.

```text
Claude Code, T3 Code, any OpenAI or Gemini client
        │ x-api-key: this machine's client key
        ▼
proxy-gateway (127.0.0.1:8317)   checks the caller, waits out a lost network, talks to kitshn
        ▼
CLIProxyAPI   (127.0.0.1:8318)   keeps the accounts, picks one, refreshes its token
        ▼
the provider
```

Both run as services of your own user and listen only on this machine. Tokens never leave it: each machine signs in
to its own accounts.

## Providers

A provider is one entry in [`recipe.json`](recipe.json):

```json
{ "id": "xai", "label": "Grok", "signIn": "https://accounts.x.ai" }
```

- `id` is CLIProxyAPI's name of the provider, and the account slot of the kitshn card.
- `signIn` is the only site that a sign-in link may open.
- `limits` is optional. It names the response headers with the use of an account, so the map can show how much is left.

No code names a provider, with one exception: an app that kitshn lets in by its identity may use only Claude models,
because kitshn checks it for the `claude` slot alone.

Before you add a provider or a new core version, check the table against a real core. The test starts one without
accounts and opens a sign-in with every provider:

```sh
CORE_BIN=/path/to/cli-proxy-api go test ./internal/core -run RealCore -v
```

## Accounts

The card of the machine offers these ops. All of them need `control` on the card.

| Op | Input | What it does |
| --- | --- | --- |
| `claude-proxy.accounts` | `cardId` | Lists every provider and its accounts: name, state, limits and reset times |
| `claude-proxy.login` | `cardId`, `slotId`, `accountId`? | Adds an account. With `accountId`, only that account can sign in again |
| `claude-proxy.logout` | `cardId`, `slotId`, `accountId`? | Removes one account. `accountId` is needed when the provider has several |

An account is `ready`, `limited` (with the time it works again), `failing`, `sign_in` or `off`. A ready account can name
single models that are at their limit. The provider counts the use of an
account on every machine, so two machines with the same account see the same limits. Each sees them as of its own last
call.

To show the accounts on the map, add the `accounts` capability to the card with `accounts.configure`: one slot for
each provider you use, `loginOp: "claude-proxy.login"`, and the `signIn` sites of those providers as `authOrigins`.

The gateway looks at the accounts every minute and reports to kitshn Health when

- an account needs a new sign-in, or nobody is signed in,
- every account of a provider is at its limit, and until when,
- CLIProxyAPI does not answer, or could not be updated,
- the settings from kitshn do not apply.

These reports name no email address. The list of accounts does, and only the answer to a caller with `control` holds it.

The gateway uses the management API of CLIProxyAPI. When that API is off, the gateway makes a key in
`<data dir>/management-key` and adds it to `config.yaml`, which the core reads without a restart. When the core already
has a management key, put the same key in that file.

CLIProxyAPI picks an account by the name of the model. GitHub Copilot and Google Antigravity also serve models named
`claude-…`, so with such an account signed in, a Claude call can go to it.

## When the network goes away

A change of VPN takes DNS away for some seconds. The gateway then waits and sends the request again, for up to 23
seconds in total. While the core itself is away, nothing was sent, so the gateway tries until it is back. When the core
says that it could not connect to the provider, the gateway waits until this machine reaches the provider and then sends
the request once more. It sends no other failed request again. If the network stays away, the answer is `503` and names
the network as the cause.

CLIProxyAPI tries several accounts itself and reports only the last failure. So in a rare case a provider gets the same
prompt twice: one account loses its connection after sending, and the next one finds no network.

## Access

- A local app presents the client key of the machine, in `x-api-key` or as a bearer token.
- A local app with a kitshn identity presents `X-Kitshn-Attest` for the audience `accounts:<cardId>`. It needs
  `accounts.use.claude` on the card, and loses a running answer when that access ends. It is refused while another
  provider is signed in, because Copilot and Antigravity also serve Claude models.

Only model calls pass the gateway. The management API of the core stays closed to its callers.

The gateway owns these values in `~/.claude/settings.json`: `env.ANTHROPIC_BASE_URL`, the `x-api-key` line of
`env.ANTHROPIC_CUSTOM_HEADERS`, and the absence of `apiKeyHelper`. Claude Code keeps its claude.ai login, so claude.ai
connectors still load. The settings file holds a copy of the client key, so do not commit it to a dotfiles repository.
The first version of the file stays in `<data dir>/claude-settings.before-provider.json`.

To replace the client key, add the new key to the core first, then write it to `<data dir>/client-key` and restart the
gateway. Running Claude sessions get `401` until they restart.

## Install

`./scripts/build-artifact.sh <platform> <new directory>` builds the gateway and downloads the core, for `darwin-arm64`,
`linux-amd64`, `linux-arm64` and `windows-amd64`. Prepare the data directory (`~/.local/share/t3-claude-proxy`):

- `bin/cli-proxy-api` (`.exe` on Windows);
- a `config.yaml` that listens on `127.0.0.1`, with
  `upstream.claude.header-defaults.native-entrypoints: ["t3-code"]`. Without that line, the core replaces the version
  of T3 Code sessions with its own;
- a private `client-key` that the core accepts.

Then run the gateway once as the user who owns the accounts:

```sh
./bin/proxy-gateway -install -kitshn /absolute/path/to/kitshn
```

It starts a missing core, installs its own service (launchd, systemd or Task Scheduler) and creates its kitshn card.
On Linux, it needs `loginctl enable-linger` for this user. It backs up a service definition that it replaces.

The kitshn state of the machine holds `enabled`, `listenPort` (8317) and `proxyPort` (8318), as in
[`examples/`](examples/). Disabled, Claude calls the core directly.

`-uninstall` removes the gateway service and restores its first backup and the Claude settings it owned. The core and
the accounts stay.

## Updates

Each push to `main` runs [`deploy.yml`](.github/workflows/deploy.yml): tests, a GitHub Release `v-<sha12>`, then
`claude-proxy.deploy` on each card of [`kitshn.recipe.ts`](kitshn.recipe.ts). The repository needs `control` on each of
those cards; the first deploy asks you for it.

**The gateway** checks the new binary against the checksums of the release, starts it once with `-version`, swaps it in
and restarts. That ends running answers, which their apps send again. The previous binary stays as `<name>.previous`.
To roll back, set `release` to an older tag in the recipe.

**The core** follows the `core.version` of [`recipe.json`](recipe.json). After each start, the gateway compares it with
the installed core. For another version it downloads the official archive, checks it against
[`checksums.txt`](third_party/cliproxyapi/checksums.txt) and your `config.yaml`, and waits for a moment without calls.
Calls that arrive during the swap wait. If the new core does not answer, the previous one comes back and Health says so.
The next start finishes an update that a crash interrupted.

To move to a new core version, change `core.version`, replace `checksums.txt` with the `checksums.txt` of that release,
and run the test above.
