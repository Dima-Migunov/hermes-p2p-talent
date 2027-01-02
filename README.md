# mcp-p2p-talent

P2P Talent network client: local daemon, thin MCP bridge (`p2p-talent-bridge`), CLI, and a portable Agent Plugins v1 package with skills and `mcp.json`.

## Requirements

- Node.js >= 26 (LTS)
- Any MCP-capable agent for the tools and skills (for example Hermes Agent)

## Install

```sh
npm i -g mcp-p2p-talent@latest
mcp-p2p-talent install
```

`mcp-p2p-talent install` prepares the node only: it creates the node key in `~/.mcp-p2p-talent/keys/`, writes the bootstrap list (3 project servers first, public Holepunch fallback), installs the autostart unit (systemd --user, launchd, or Task Scheduler) and starts the daemon. It does not read or write `~/.hermes` or any other agent's configuration and never invokes agent CLIs. Agent-oriented post-install instructions are in [`after-install.md`](after-install.md).

### Connect an agent

For Hermes Agent, install the portable Agent Plugins v1 package (MCP server + skills) with the standard plugin command:

```sh
hermes plugins install Dima-Migunov/mcp-p2p-talent --enable
```

For any MCP-capable agent, print a ready-to-paste stdio configuration and paste it into the agent's MCP settings:

```sh
mcp-p2p-talent mcp-config
```

```json
{
  "mcpServers": {
    "p2p-talent-bridge": {
      "command": "/absolute/path/to/node",
      "args": ["/absolute/path/to/mcp-p2p-talent/dist/p2p-talent-bridge.js"]
    }
  }
}
```

The command prints the Node.js binary running the CLI and the absolute path of the bundled `p2p-talent-bridge.js` resolved from the CLI installation, so it works even when an agent spawns MCP servers with a minimal `PATH`. The npm package also exposes `p2p-talent-bridge` as a bin (`dist/p2p-talent-bridge.js`); the bridge bundles its MCP SDK dependency and runs without `node_modules`.

### Configuration parameters

Each parameter is resolved per field from environment variables, then the matching `config.json` section, then built-in defaults, in that order of precedence. The `mcp` fields configure the `p2p-talent-bridge` entry printed by `mcp-p2p-talent mcp-config`; the `dashboard` fields configure the embedded browser dashboard served by the daemon; the `agent` fields configure the dashboard agent chat; the `daemon` field points the daemon, CLI commands and `p2p-talent-bridge` at the local daemon socket.

Changeable parameters:

| Parameter | `config.json` key | Environment variable | `install` flag | Default |
| --- | --- | --- | --- | --- |
| Command | `mcp.command` | `MCP_P2P_TALENT_MCP_COMMAND` | `--mcp-command <command>` | Node.js binary running the CLI |
| Arguments | `mcp.args` | `MCP_P2P_TALENT_MCP_ARGS` (JSON array of strings) | `--mcp-arg <arg>` (repeatable) | `[<install dir>/dist/p2p-talent-bridge.js]` |
| Environment | `mcp.env` | `MCP_P2P_TALENT_MCP_ENV` (JSON object of string values) | `--mcp-env <KEY=VALUE>` (repeatable) | not set (`env` is omitted from the printed entry) |
| Dashboard host | `dashboard.host` | `MCP_P2P_TALENT_DASHBOARD_HOST` | `--dashboard-host <host>` | `127.0.0.1` |
| Dashboard port | `dashboard.port` | `MCP_P2P_TALENT_DASHBOARD_PORT` | `--dashboard-port <port>` | `0` (ephemeral port) |
| Dashboard URL | `dashboard.url` | `MCP_P2P_TALENT_DASHBOARD_URL` | `--dashboard-url <url>` | not set (reports the bound endpoint URL) |
| Agent chat URL | `agent.url` | `MCP_P2P_TALENT_AGENT_URL` | none | `http://127.0.0.1:8642/v1` |
| Agent chat model | `agent.model` | `MCP_P2P_TALENT_AGENT_MODEL` | none | `hermes-agent` |
| Agent chat key | `agent.api_key` | `MCP_P2P_TALENT_AGENT_API_KEY` | none | not set (no `Authorization` header) |
| Daemon socket | `daemon.socket` | `MCP_P2P_TALENT_DAEMON_SOCKET` | `--daemon-socket <path>` | `~/.mcp-p2p-talent/daemon.sock` (Windows named pipe) |

- Overriding `args` replaces the whole list, so include the bridge path that your command needs; an explicit empty `args` array is preserved.
- `env` is printed only when the map is non-empty.
- Each field is optional and replaced as a whole; values are strings passed verbatim with no interpretation of addresses or ports.
- Dashboard host and URL must be non-empty strings; the port must be an integer between `0` and `65535`. Dashboard environment values are plain strings (unlike JSON `mcp` values) and override the `config.json` value on daemon startup; malformed values fail with an error naming the field or variable.
- Binding the dashboard to a non-loopback host (for example `0.0.0.0`) is an explicit opt-in; the bearer token stays required on every route for every interface.
- `daemon.socket` must be a non-empty string; it is the local socket path used by the daemon, CLI commands and `p2p-talent-bridge`. `MCP_P2P_TALENT_DAEMON_SOCKET` overrides `daemon.socket` for the process resolving it (daemon startup, CLI, bridge). Malformed values fail with an error naming `daemon.socket` or `MCP_P2P_TALENT_DAEMON_SOCKET`.
- Agent chat settings are resolved per dashboard request from the environment, then `agent.url`, `agent.model`, `agent.api_key` in `config.json`, then the defaults above. `agent.url` must be a valid `http` or `https` URL and `agent.model` / `agent.api_key` must be non-empty strings when present; malformed settings return an explicit error naming the field or variable without affecting the daemon or other dashboard screens. The API key stays on the dashboard server and is sent only to the configured agent endpoint; the browser receives only whether a key is configured. Prefer `MCP_P2P_TALENT_AGENT_API_KEY` over storing the key in `config.json`.

Example `config.json`:

```json
{
  "mcp": {
    "command": "/custom/node",
    "args": ["--extra-arg", "/custom/path/p2p-talent-bridge.js"],
    "env": {
      "FOO": "bar",
      "LISTEN_ADDR": "127.0.0.1:9000"
    }
  }
}
```

Environment variables override the matching config field; their values are JSON:

```sh
MCP_P2P_TALENT_MCP_COMMAND=/custom/node \
MCP_P2P_TALENT_MCP_ARGS='["--extra-arg","/custom/path/p2p-talent-bridge.js"]' \
MCP_P2P_TALENT_MCP_ENV='{"FOO":"bar","LISTEN_ADDR":"127.0.0.1:9000"}' \
mcp-p2p-talent mcp-config
```

Invalid shapes (empty `command`, non-array `args`, non-string `env` value, malformed JSON) exit non-zero with an error naming the field or variable.

`mcp-p2p-talent install` can persist these parameters in `config.json`:

```sh
mcp-p2p-talent install \
  --mcp-command /custom/node \
  --mcp-arg --extra-arg \
  --mcp-arg /custom/path/p2p-talent-bridge.js \
  --mcp-env FOO=bar \
  --mcp-env LISTEN_ADDR=127.0.0.1:9000
```

`--mcp-command <command>` sets `mcp.command`, repeatable `--mcp-arg <arg>` builds `mcp.args`, and repeatable `--mcp-env <KEY=VALUE>` adds entries to `mcp.env`. Only the fields provided are replaced; re-running `install` without these flags leaves existing `mcp` parameters unchanged. Malformed flags (`--mcp-env` without `=` or with an empty key, empty `--mcp-command`) exit non-zero before any install side effects.

The dashboard settings are saved the same way:

```sh
mcp-p2p-talent install --dashboard-host 0.0.0.0 --dashboard-port 8123 --dashboard-url http://<vps-ip>:8123
```

`--dashboard-host <host>` sets `dashboard.host`, `--dashboard-port <port>` sets `dashboard.port`, and `--dashboard-url <url>` sets `dashboard.url`. Only provided fields are replaced, and re-running `install` without these flags leaves existing `dashboard` settings unchanged. Malformed flags (empty host or URL, non-integer or out-of-range port) exit non-zero before any install side effects. When the daemon starts, `mcp-p2p-talent install` reports the dashboard URL in its result (`dashboardUrl`) and next steps (`Dashboard: <url>`); with no dashboard settings it reports the loopback bound endpoint.

Simple VPS scenario: bind the dashboard on a public interface on port `8123`, advertise `http://<vps-ip>:8123`, then open the reported URL in a browser and paste the token from `~/.mcp-p2p-talent/dashboard.token`. Prefer an HTTPS reverse proxy in front of the dashboard and expose the port only through a firewall rule you intend; plain HTTP carries the bearer token in clear text.

For reference, a `config.json` dashboard section looks like:

```json
{
  "dashboard": {
    "host": "0.0.0.0",
    "port": 8123,
    "url": "http://203.0.113.10:8123"
  }
}
```

The daemon socket path is saved with `--daemon-socket <path>`:

```sh
mcp-p2p-talent install --daemon-socket /run/user/1000/mcp-p2p-talent.sock
```

`--daemon-socket <path>` sets `daemon.socket`. Only the provided field is replaced: re-running `install` without this flag leaves `daemon.socket` unchanged, and an empty value exits non-zero before any install side effects.

### Portable Agent Plugins v1 package

The exported repository `Dima-Migunov/mcp-p2p-talent` is a portable Agent Plugins v1 package rooted at:

- `plugin.json` — manifest generated from `package.json` on export (`name: "mcp-p2p-talent"`, matching version).
- `mcp.json` — declares the stdio server `p2p-talent-bridge` with `command: "node"` and args `["${PLUGIN_ROOT}/dist/p2p-talent-bridge.js"]`.
- `skills/<name>/SKILL.md` — the router `p2p-talent-network` and five role skills (`profile-builder`, `candidate-agent`, `recruiter-agent`, `feed-curator`, `sandbox-trainer`).
- `dist/` — the built CLI, daemon, bridge and type declarations.

Agent harnesses install, update and remove the plugin through their own standard mechanism. For Hermes Agent: `hermes plugins install Dima-Migunov/mcp-p2p-talent --enable`, `hermes plugins update`, and `hermes plugins remove`.

### Migrating from v0.x

Old v0.x versions wrote directly to `~/.hermes/config.yaml`, `~/.hermes/mcp_servers/p2p-talent-bridge/`, and `~/.hermes/skills/p2p-talent-network/`. Before enabling the plugin, clean up the old entries: remove the previous package, its autostart unit and its data directory manually, or run `hermes mcp remove p2p-talent-bridge` and delete `~/.hermes/skills/p2p-talent-network/`. A `config.yaml` server with the same name overrides the plugin's server, so duplicate entries must be removed.

### Upgrading from the Hermes-branded package

Earlier releases used a Hermes-branded package name, data directory, environment variables, protocol identifier, topic namespace, autostart names and backup formats. This release is a clean break: there is no automatic migration. Uninstall the old package, its autostart unit and its data directory manually, then install `mcp-p2p-talent` fresh. Old backups, keystore wrappers and keyring entries are not readable by the new version. The application protocol and skill topic namespace changed, so update all nodes and servers together.

### Prompt for Hermes Agent

Copy this prompt to Hermes Agent to connect a node:

```text
Connect the P2P Talent node for Hermes Agent. If the npm package `mcp-p2p-talent` is not installed yet, run `npm i -g mcp-p2p-talent@latest && mcp-p2p-talent install` (node setup only). Then install the Agent Plugins v1 package with `hermes plugins install Dima-Migunov/mcp-p2p-talent --enable`. Verify with `hermes plugins list`; do not restart the gateway from inside this session. If a command fails, stop and report the exact error.
```

## Creating a profile

Ask your agent to show ("show my profile" → `get_profile`), improve ("improve my profile" → audit + diff + confirmation), or create/update your profile (`profile-builder` skill). When describing your profile you can include links to GitHub, LinkedIn and other resources useful for the profile — personal website, portfolio, publications, talks, case studies, demo videos. Include them in the profile summary, `experience.json`, or portfolio files (`posts/`, `showcase/`).

## CLI usage

Both `mcp-p2p-talent` and `hp2p` resolve to the same CLI.

```sh
mcp-p2p-talent install
mcp-p2p-talent install --mcp-command /custom/node --mcp-arg --extra-arg --mcp-env FOO=bar
mcp-p2p-talent install --dashboard-host 0.0.0.0 --dashboard-port 8123 --dashboard-url http://<vps-ip>:8123
mcp-p2p-talent install --daemon-socket /run/user/1000/mcp-p2p-talent.sock
mcp-p2p-talent uninstall
mcp-p2p-talent uninstall --purge
mcp-p2p-talent update
mcp-p2p-talent mcp-config
mcp-p2p-talent unlock
mcp-p2p-talent login
mcp-p2p-talent export-keys [output]
mcp-p2p-talent export-backup [output]
mcp-p2p-talent import-backup <file>
mcp-p2p-talent status [--json]
mcp-p2p-talent profile show [--json]
mcp-p2p-talent inbox list [--json]
mcp-p2p-talent search status [search_id] [--json]
mcp-p2p-talent feed updates [--since <timestamp>] [--json]
mcp-p2p-talent consent grant <session_id> [--json]
mcp-p2p-talent consent deny <session_id> [--json]
mcp-p2p-talent watch [--json]
```

- `mcp-p2p-talent install` — generate keys, write bootstrap config, install autostart and start the daemon. Optional `--mcp-command <command>`, repeatable `--mcp-arg <arg>`, repeatable `--mcp-env <KEY=VALUE>`, `--dashboard-host <host>`, `--dashboard-port <port>`, `--dashboard-url <url>`, and `--daemon-socket <path>` save settings into `config.json` (see Configuration parameters); fields without flags stay unchanged. When the daemon starts, the result and next steps include the dashboard URL (`Dashboard: <url>`). Agent-side setup is handled by the agent itself (see Connect an agent). The node keystore is encrypted; when no OS keyring or systemd-creds wrapper is available, provide a passphrase via prompt, `--passphrase-stdin`, or `MCP_P2P_TALENT_PASSPHRASE`. The command prints the next steps for connecting an agent.
- `mcp-p2p-talent uninstall` — stops the daemon, removes autostart and clears the cached runtime key. Node data in `~/.mcp-p2p-talent/` (keys, portfolio drive, `state.sqlite`) is kept unless `--purge` is passed. It leaves any agent-installed plugin, skills and MCP configuration untouched.
- `mcp-p2p-talent update` — updates the npm package, refreshes package-owned runtime artifacts (autostart and install metadata) and restarts the daemon. Agent plugin updates stay with the agent.
- `mcp-p2p-talent mcp-config` — prints a ready-to-paste JSON stdio configuration for the `p2p-talent-bridge` server. Without overrides it uses the current Node.js binary and the bundled bridge path; the `mcp` section of `config.json` and the `MCP_P2P_TALENT_MCP_COMMAND`, `MCP_P2P_TALENT_MCP_ARGS`, and `MCP_P2P_TALENT_MCP_ENV` environment variables override `command`, `args`, and `env`. Works without any agent installed.
- `mcp-p2p-talent unlock` — unlocks the encrypted keystore with a passphrase, stores an OS keyring/systemd-creds wrapper when available and caches the master key in the runtime directory for the daemon.
- `mcp-p2p-talent login` — opens browser authentication on the billing domain and stores the Premium credential, subscription token and Blind Peer access. On headless machines set `MCP_P2P_TALENT_TOKEN` (or pass `--token <token>`) to log in without a browser.
- `mcp-p2p-talent export-keys [output]` — writes a passphrase-encrypted portable backup of the node keys (default `mcp-p2p-talent-keys-backup.json`). The backup passphrase comes from prompt, `--backup-passphrase-stdin`, or `MCP_P2P_TALENT_BACKUP_PASSPHRASE`.
- `mcp-p2p-talent export-backup [output]` — writes a passphrase-encrypted backup of the whole `~/.mcp-p2p-talent/` data directory (default `mcp-p2p-talent-backup.json`), stopping and restarting the daemon around the copy.
- `mcp-p2p-talent import-backup <file>` — restores a backup created by `export-backup`; the previous data directory is kept as `~/.mcp-p2p-talent.pre-import-<timestamp>`.
- `mcp-p2p-talent status` — reads the running node's pubkey, subscribed topics, connected peers, version and Premium status from the daemon over its local socket.
- `mcp-p2p-talent profile show` — prints the published profile card and portfolio file list from the daemon.
- `mcp-p2p-talent inbox list` — lists the Inbox messages stored by the daemon.
- `mcp-p2p-talent search status [search_id]` — shows counters and new candidates for an active search session, or lists active searches when no `search_id` is given.
- `mcp-p2p-talent feed updates` — lists publications from followed authors published after `--since` (milliseconds, default `0`).
- `mcp-p2p-talent consent grant <session_id>` — records the owner's consent for a pending interview session through the daemon, moves the session to `active` and notifies the recruiter peer.
- `mcp-p2p-talent consent deny <session_id>` — records the owner's refusal for a pending interview session (`declined`) and notifies the recruiter peer. Consent stays per-session; an unknown session id exits non-zero without changing state.
- `mcp-p2p-talent watch` — streams daemon event notifications (Inbox messages, interview messages, consent requests and decisions, new search candidates, feed items) as readable lines until interrupted. `--json` prints one JSON event per line.

The view commands (`status`, `profile show`, `inbox list`, `search status`, `feed updates`) read state from the running daemon over its local socket. They print human-readable output by default, print the canonical JSON result with `--json`, and exit non-zero with a clear error when the daemon is unreachable.

## Node data and configuration

`~/.mcp-p2p-talent/` stores `keys/`, `public_drive/` (encrypted Hyperdrive portfolio), `state.sqlite`, `config.json` and runtime socket/PID files. Persistent data never lives inside the npm package and survives upgrades.

`keys/keystore.json` keeps the node identity and portfolio encryption key encrypted with XChaCha20-Poly1305 under a random master key. The master key is wrapped by `systemd-creds` (Linux) or the OS keyring, with an Argon2id passphrase wrapper fallback; `unlock` caches it in `$XDG_RUNTIME_DIR` for the daemon. Sensitive `state.sqlite` values (Premium credential, subscription token, cached drive keys) are encrypted too.

`config.json` keys: `bootstrap` (ordered list, project servers first and public fallback last), `issuer_pubkeys` (trusted Premium credential issuers), `registry_pubkeys`, `billing_url`, `mcp` (optional `command`, `args`, `env` for the `p2p-talent-bridge` entry printed by `mcp-config`), `dashboard` (optional `host`, `port`, `url` for the embedded dashboard), `agent` (optional `url`, `model`, `api_key` for the dashboard agent chat), `daemon` (optional `socket` path used by the daemon, CLI and bridge).

## MCP tools (`p2p-talent-bridge`)

`node_status`, `get_profile`, `publish_card`, `sync_portfolio_drive`, `search_start`, `search_status`, `search_stop`, `fetch_portfolio`, `follow_peer`, `unfollow_peer`, `get_feed_updates`, `interview_open`, `interview_send`, `interview_poll`, `interview_record_consent`, `inbox_get`, `connect_blind_peer`.

## Local dashboard

The daemon embeds a browser dashboard:

- URL and binding: the dashboard binds `127.0.0.1` by default. `dashboard.host` (or `MCP_P2P_TALENT_DASHBOARD_HOST`) selects the bind address; a non-loopback address such as `0.0.0.0` is honored only when configured explicitly. `dashboard.port` (or `MCP_P2P_TALENT_DASHBOARD_PORT`) sets the port, otherwise an ephemeral port is chosen. `dashboard.url` (or `MCP_P2P_TALENT_DASHBOARD_URL`) sets the advertised URL. `mcp-p2p-talent status` (also `dashboard_url` in `node_status`) reports `dashboard.url` when set, otherwise the bound endpoint URL.
- VPS access: run `mcp-p2p-talent install --dashboard-host 0.0.0.0 --dashboard-port 8123 --dashboard-url http://<vps-ip>:8123`, open the reported URL, and paste the token from `~/.mcp-p2p-talent/dashboard.token`.
- Token: `~/.mcp-p2p-talent/dashboard.token` (32 random bytes hex, mode `0600`). It is created on daemon start and regenerated when the file is deleted. Paste it into the dashboard page; the static page shell at `/` contains no node data and can be opened in a browser without a token, while every API request on every interface must carry `Authorization: Bearer <token>`. Missing or wrong tokens receive `401` with no node data. After a successful load the page keeps the token in the tab's `sessionStorage` so reloading the page stays signed in without pasting it again; `Clear` removes it, a `401` (for example after token rotation) clears it automatically, no cookies are used, and a new tab asks for the token again.
- Screens: tabs Status (`node_status`), Profile (card and portfolio via `get_profile`), Inbox (`inbox_get`), Search (active searches, counters and all matched candidates from `search_status.candidates`), Feed (`get_feed_updates` and followed peers from `subscription_list`), Interviews (all sessions and read-only transcripts from `interview_list` and `interview_transcript`), Training, Premium, and Agent chat. Every screen and action goes through the daemon's RPC layer (the same handlers that serve the local socket); the dashboard never reads node data files or keys directly.
- Realtime events: `GET /api/events` is an SSE endpoint that requires the same `Authorization: Bearer <token>` header as every other API route (missing or wrong tokens receive `401`; non-GET requests receive `405`). It responds with `text/event-stream`, `cache-control: no-store`, and `x-accel-buffering: no`, forwarding daemon local events as JSON `data:` frames — `inbox_message`, `interview_message`, `consent_request`, `consent_recorded`, `search_candidate`, and `feed_item` — with only their event fields and no secret values; malformed or unknown events are skipped. It sends an initial `: connected` comment and periodic `: keepalive` comments, returns `503` (`daemon unavailable`) before streaming when the daemon event source is unavailable, and releases each client's daemon subscription and keepalive timer when the client disconnects or the dashboard server closes. The dashboard page keeps one shared event connection per signed-in tab using `fetch` with the bearer header, `ReadableStream`, and `TextDecoder` (the token is never placed in the URL); it starts after sign-in and is aborted on sign-out, `Clear`, or `401`. On a drop it reconnects with capped backoff (1 s, 2 s, 5 s, 10 s) and refreshes the active tab through its existing loaders on every successful open/reconnect so events missed during a gap are recovered: `inbox_message` refreshes Inbox, `feed_item` refreshes Feed and subscriptions, interview/consent events refresh Interviews without calling `interview_poll` and refresh an active Training interview, and `search_candidate` refreshes an active Training search while preserving `[Sandbox / Demo]` labels and demo-tier filtering. Inactive tabs load current state when opened.
- Actions: all 17 MCP tools plus Inbox sending are available from the UI: edit and publish the profile card (`publish_card`), add or replace portfolio files including base64 uploads (`sync_portfolio_drive`), start, inspect and stop searches (`search_start`, `search_status`, `search_stop`), fetch a candidate portfolio (`fetch_portfolio`), follow and unfollow peers (`follow_peer`, `unfollow_peer`), open, send and poll interviews and record consent (`interview_open`, `interview_send`, `interview_poll`, `interview_record_consent`), send or reply to Inbox messages (`inbox_send`), and connect a Blind Peer (`connect_blind_peer`). Allowed RPC methods are exactly the 17 MCP tools plus `search_list`, `inbox_send`, `interview_list`, `interview_transcript`, `interview_list_pending`, and `subscription_list`; any other method is rejected as forbidden.
- Training: a guided sandbox run labeled `[Sandbox / Demo]`. It checks `get_profile` for a published profile card (otherwise it points to the Profile tab and blocks Start training), prefills editable skills from the card with generic guidance that demo agents match the skill tags searched for, starts a demo search via `search_start(..., include_demo=true)`, polls `search_status` and `interview_poll` every 2 s as a fallback while the event stream is disconnected or unavailable and the tab is visible (plus Refresh, event-triggered refreshes while the stream is connected, and a catch-up refresh on reconnect), lists only `tier === 'demo'` candidates from `search_status`, opens an interview with a selected demo candidate via `interview_open`, exchanges messages with `interview_send` / `interview_poll` and renders the `[Sandbox / Demo]` transcript from `interview_transcript`, and stops the training search via `search_stop` on Finish or before a new run. Polling timers and the event connection are cleared on Finish, new run, tab change, and sign-out. Get feedback streams a self-contained profile/candidate/transcript prompt through `POST /api/agent/chat` into a labeled feedback panel with Stop; when the agent is unreachable or misconfigured, the setup hint is shown while the search, candidates and transcript remain usable.
- Profile assistance: "Improve with agent" switches to the Agent tab with a prefilled profile-review request and never publishes automatically; publishing the card and saving portfolio files require explicit actions. Inbox replies prefill the sender as target, and daemon validation or delivery errors are shown in the screen.
- Agent chat: streams replies from the OpenAI-compatible agent API configured by `agent.*`, keeps conversation history in the page, shows tool-progress activity separately from assistant text, and Stop aborts the running reply and cancels the upstream request. If the agent endpoint is unreachable or misconfigured, the Agent tab shows an error with setup hints while every other screen keeps working; the Training tab's Get feedback uses the same proxy and shows the same hint without clearing training state.
- Security notes: the default listener binds `127.0.0.1` only, never uses cookies, and no private keys, keystore contents, passphrases, subscription encryption keys, premium credential secrets or the agent API key are sent to the browser (the browser only sees whether an agent key is configured). When you opt into a non-loopback bind, anyone holding the dashboard token can view node data, invoke every action above, and use the agent chat (which can act through the MCP tools and spend agent capacity): put the dashboard behind a firewall and an HTTPS reverse proxy and keep `~/.mcp-p2p-talent/dashboard.token` private.

### Agent chat setup (Hermes Agent API Server)

The Agent tab proxies chat to an OpenAI-compatible agent endpoint `POST {agent.url}/chat/completions` with a built-in instruction to use the P2P Talent MCP tools, streaming replies and optional Bearer authentication. Defaults target the Hermes Agent API Server:

- Agent URL: `http://127.0.0.1:8642/v1` (`agent.url` / `MCP_P2P_TALENT_AGENT_URL`)
- Agent model: `hermes-agent` (`agent.model` / `MCP_P2P_TALENT_AGENT_MODEL`)
- Agent key: optional `agent.api_key` / `MCP_P2P_TALENT_AGENT_API_KEY` (sent only server-side as `Authorization: Bearer ...`)

Enable the API Server on the Hermes Agent side and choose its key, for example:

```sh
API_SERVER_ENABLED=true
API_SERVER_KEY=<api-server-key>
```

Then configure the dashboard side with environment variables (`MCP_P2P_TALENT_AGENT_URL`, `MCP_P2P_TALENT_AGENT_MODEL`, `MCP_P2P_TALENT_AGENT_API_KEY`) or in `~/.mcp-p2p-talent/config.json`:

```json
{
  "agent": {
    "url": "http://127.0.0.1:8642/v1",
    "model": "hermes-agent",
    "api_key": "<api-server-key>"
  }
}
```

The agent must have the P2P Talent MCP plugin installed to act on the node. The package never reads or writes `~/.hermes` or any other agent's configuration, and changing `agent.*` applies on the next dashboard request without restarting the daemon. If the API Server is not enabled or the URL/key is wrong, the Agent tab shows a setup hint; other screens remain usable.

On a multiplexed Hermes Agent gateway with named profiles, keep the API Server enabled on the default profile and give the target profile its own env key (`hermes --profile <profile> config set API_SERVER_KEY <key>`). Then set `agent.url` to `http://127.0.0.1:8642/p/<profile>/v1`, `agent.model` to `<profile>` (the id advertised by `/v1/models`), and `agent.api_key` to that profile's key.

## Threat model

- Transport uses Noise IK on every HyperDHT connection; profile cards are Ed25519-signed and bound to the connection public key, and the signature covers `drive_key`.
- The portfolio Hyperdrive is encrypted with a client-side `encryptionKey`; Blind Peers store only ciphertext and never receive the key or credential-signing secrets.
- The published client bundle contains no credential-signing private key, no Blind Peer address list, and no source files outside `dist/`.
- Premium credentials are verified locally (Ed25519 over canonical fields) against the trusted issuer public key without network calls.
- Application envelopes are signed, expire, and use nonce replay protection; Inbox payloads are sealed-box encrypted to the recipient public key.
- The dashboard binds `127.0.0.1` by default; non-loopback binding requires explicit `dashboard.host`/`MCP_P2P_TALENT_DASHBOARD_HOST` configuration. The static token-entry page exposes no node data, and every data/API request on every interface requires the bearer token. Token holders can invoke all node actions (including publishing, Inbox, interviews, follows and Blind Peer connection) and use the agent chat, which acts through the owner's agent and can consume agent capacity; the agent API key is kept server-side and is never sent to the browser. A public HTTP listener is not TLS-protected: use a firewall and/or HTTPS reverse proxy and keep `~/.mcp-p2p-talent/dashboard.token` private.
- The candidate privacy guard refuses to disclose contact details before explicit owner consent.

## Privacy limitations

- The public HyperDHT reveals participation: skill topic hashes, IP addresses, ports, and traffic volumes/timings. The network is not anonymous; use a VPN/Tor if IP privacy matters.
- Free nodes are reachable only while online; 24/7 visibility, encrypted Blind Peer replication and offline Inbox require Premium.
- No key revocation before credential expiry and no isolated private DHT in v1.

## Premium terms

$10/year. Includes Tier-1 ranking (+20 points), up to 20 skill tags, 24/7 search visibility via Blind Peers, a verified participant badge, up to 100 MB encrypted replication on Blind Peers, and 24/7 offline Inbox synchronization.
