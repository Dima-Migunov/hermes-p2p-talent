# hermes-p2p-talent

Hermes P2P Talent network client for Hermes Agent: local daemon, thin MCP bridge (`p2p-talent-bridge`), CLI, and agent skills.

## Requirements

- Node.js >= 26 (LTS)
- Hermes Agent (for MCP tools and skills)

## Install

```sh
npm i -g hermes-p2p-talent@latest
hermes-p2p-talent install
```

`hermes-p2p-talent install` creates the node key in `~/.hermes-p2p/keys/`, copies the skills to `~/.hermes/skills/p2p-talent-network/`, installs the MCP bridge in `~/.hermes/mcp_servers/p2p-talent-bridge/` and registers it in `~/.hermes/config.yaml` (`mcp_servers`), writes the bootstrap list (3 project servers first, public Holepunch fallback), installs the autostart unit (systemd --user, launchd, or Task Scheduler) and starts the daemon. Hermes picks up the new MCP server from `config.yaml` automatically (hot reconcile), so no gateway restart is required. Agent-oriented post-install instructions are in [`after-install.md`](after-install.md).

### Prompt for Hermes Agent

Copy this prompt to Hermes Agent to install the MCP:

```text
Install the P2P Talent MCP for Hermes Agent: run `npm i -g hermes-p2p-talent@latest && hermes-p2p-talent install`, then verify with `hermes mcp test p2p-talent-bridge`. Hermes picks up the new MCP server from config automatically — do not restart the gateway from inside this session. If a command fails, stop and report the exact error.
```

## Creating a profile

Ask Hermes Agent to show ("show my profile" → `get_profile`), improve ("improve my profile" → audit + diff + confirmation), or create/update your profile (`profile-builder` skill). When describing your profile you can include links to GitHub, LinkedIn and other resources useful for the profile — personal website, portfolio, publications, talks, case studies, demo videos. Include them in the profile summary, `experience.json`, or portfolio files (`posts/`, `showcase/`).

## CLI usage

Both `hermes-p2p-talent` and `hp2p` resolve to the same CLI.

```sh
hermes-p2p-talent install
hermes-p2p-talent uninstall
hermes-p2p-talent uninstall --purge
hermes-p2p-talent update
hermes-p2p-talent unlock
hermes-p2p-talent login
hermes-p2p-talent export-keys [output]
hermes-p2p-talent export-backup [output]
hermes-p2p-talent import-backup <file>
```

- `hermes-p2p-talent install` — generate keys, copy skills, register the MCP bridge, write bootstrap config, install autostart and start the daemon. The node keystore is encrypted; when no OS keyring or systemd-creds wrapper is available, provide a passphrase via prompt, `--passphrase-stdin`, or `HERMES_P2P_PASSPHRASE`.
- `hermes-p2p-talent uninstall` — stops the daemon and removes autostart, MCP registration and skills. Node data in `~/.hermes-p2p/` (keys, portfolio drive, `state.sqlite`) is kept unless `--purge` is passed.
- `hermes-p2p-talent update` — updates the npm package, refreshes the installed bridge, skills and Hermes config registration, and restarts the daemon.
- `hermes-p2p-talent unlock` — unlocks the encrypted keystore with a passphrase, stores an OS keyring/systemd-creds wrapper when available and caches the master key in the runtime directory for the daemon.
- `hermes-p2p-talent login` — opens browser authentication on the billing domain and stores the Premium credential, subscription token and Blind Peer access. On headless machines set `HERMES_P2P_TOKEN` (or pass `--token <token>`) to log in without a browser.
- `hermes-p2p-talent export-keys [output]` — writes a passphrase-encrypted portable backup of the node keys (default `hermes-p2p-talent-keys-backup.json`). The backup passphrase comes from prompt, `--backup-passphrase-stdin`, or `HERMES_P2P_BACKUP_PASSPHRASE`.
- `hermes-p2p-talent export-backup [output]` — writes a passphrase-encrypted backup of the whole `~/.hermes-p2p/` data directory (default `hermes-p2p-talent-backup.json`), stopping and restarting the daemon around the copy.
- `hermes-p2p-talent import-backup <file>` — restores a backup created by `export-backup`; the previous data directory is kept as `~/.hermes-p2p.pre-import-<timestamp>`.

## Node data and configuration

`~/.hermes-p2p/` stores `keys/`, `public_drive/` (encrypted Hyperdrive portfolio), `state.sqlite`, `config.json` and runtime socket/PID files. Persistent data never lives inside the npm package and survives upgrades.

`keys/keystore.json` keeps the node identity and portfolio encryption key encrypted with XChaCha20-Poly1305 under a random master key. The master key is wrapped by `systemd-creds` (Linux) or the OS keyring, with an Argon2id passphrase wrapper fallback; `unlock` caches it in `$XDG_RUNTIME_DIR` for the daemon. Sensitive `state.sqlite` values (Premium credential, subscription token, cached drive keys) are encrypted too.

`config.json` keys: `bootstrap` (ordered list, project servers first and public fallback last), `issuer_pubkeys` (trusted Premium credential issuers), `registry_pubkeys`, `billing_url`.

## MCP tools (`p2p-talent-bridge`)

`node_status`, `get_profile`, `publish_card`, `sync_portfolio_drive`, `search_start`, `search_status`, `search_stop`, `fetch_portfolio`, `follow_peer`, `unfollow_peer`, `get_feed_updates`, `interview_open`, `interview_send`, `interview_poll`, `inbox_get`, `connect_blind_peer`.

## Threat model

- Transport uses Noise IK on every HyperDHT connection; profile cards are Ed25519-signed and bound to the connection public key, and the signature covers `drive_key`.
- The portfolio Hyperdrive is encrypted with a client-side `encryptionKey`; Blind Peers store only ciphertext and never receive the key or credential-signing secrets.
- The published client bundle contains no credential-signing private key, no Blind Peer address list, and no source files outside `dist/`.
- Premium credentials are verified locally (Ed25519 over canonical fields) against the trusted issuer public key without network calls.
- Application envelopes are signed, expire, and use nonce replay protection; Inbox payloads are sealed-box encrypted to the recipient public key.
- The candidate privacy guard refuses to disclose contact details before explicit owner consent.

## Privacy limitations

- The public HyperDHT reveals participation: skill topic hashes, IP addresses, ports, and traffic volumes/timings. The network is not anonymous; use a VPN/Tor if IP privacy matters.
- Free nodes are reachable only while online; 24/7 visibility, encrypted Blind Peer replication and offline Inbox require Premium.
- No key revocation before credential expiry and no isolated private DHT in v1.

## Premium terms

$10/year. Includes Tier-1 ranking (+20 points), up to 20 skill tags, 24/7 search visibility via Blind Peers, a verified participant badge, up to 100 MB encrypted replication on Blind Peers, and 24/7 offline Inbox synchronization.
