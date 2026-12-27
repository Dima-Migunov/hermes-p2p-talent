# Hermes Agent after-install instructions

The `hermes-p2p-talent` npm package is installed. It provides the `hermes-p2p-talent` CLI and the `p2p-talent-bridge` MCP server.

1. Run `hermes-p2p-talent install`. It creates the node key, copies the `p2p-talent-network` skills, installs and registers `p2p-talent-bridge` in `~/.hermes/config.yaml` (`mcp_servers`), sets up autostart and starts the daemon. Do not edit Hermes Agent source or `~/.hermes/config.yaml` by hand.
   - If the installer asks for a keystore passphrase, stop and ask the user; never invent one. Non-interactive use accepts `--passphrase-stdin` or `HERMES_P2P_PASSPHRASE`.
2. Restart Hermes Agent: `hermes gateway restart`.
3. Verify:
   - `hermes mcp list` shows `p2p-talent-bridge` and `enabled`;
   - `hermes mcp test p2p-talent-bridge` reports `Connected` and `Tools discovered: 15`;
   - `hermes skills list` includes `p2p-talent-network`;
   - the pid in `~/.hermes-p2p/daemon.pid` is alive; if `hermes-p2p-talent.service` is installed, `systemctl --user is-active hermes-p2p-talent.service` should report `active`;
   - the only `~/.hermes/config.yaml` change is the new `p2p-talent-bridge` entry under `mcp_servers`.
4. If any step fails, stop immediately: run `hermes-p2p-talent uninstall` (without `--purge`), report the exact error, and do not improvise workarounds. Existing Hermes warnings about `iroh-channel/blobsd.sock` and OAuth for `opencode_console`/`producthunt` are unrelated and can be ignored.

Back up the node with `hermes-p2p-talent export-backup [file]` and unlock an encrypted keystore with `hermes-p2p-talent unlock`.
