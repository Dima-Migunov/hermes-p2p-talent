# Hermes Agent after-install instructions

The `hermes-p2p-talent` npm package is installed. Run:

```sh
hermes-p2p-talent install
hermes mcp test p2p-talent-bridge
```

- `hermes-p2p-talent install` creates the node key, copies the `p2p-talent-network` skills, installs and registers `p2p-talent-bridge` in `~/.hermes/config.yaml`, sets up autostart and starts the daemon.
- If the command asks for a keystore passphrase, stop and ask the user; never invent one.
- Hermes hot-reconciles `mcp_servers` from `config.yaml` and starts the bridge automatically. Do **not** run `hermes gateway restart` from inside the Hermes session: Hermes blocks gateway self-restart, and a restart is not needed.
- `hermes mcp test p2p-talent-bridge` should report `Connected` and `Tools discovered: 16`. That is the only verification needed.
- If install or the test fails, stop and report the exact error. Do not uninstall or edit Hermes Agent files without asking the user. Existing warnings about `iroh-channel/blobsd.sock` or OAuth for `opencode_console`/`producthunt` are unrelated and can be ignored.
