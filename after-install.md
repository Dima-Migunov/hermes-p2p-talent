# After-install instructions

The `mcp-p2p-talent` npm package is installed. Run:

```sh
mcp-p2p-talent install
```

- `mcp-p2p-talent install` prepares the node only: it creates the node key, writes the bootstrap list, sets up autostart and starts the daemon. It does not modify `~/.hermes` or any other agent's files and never invokes agent CLIs.
- If the command asks for a keystore passphrase, stop and ask the user; never invent one.

## Hermes Agent

Install the portable Agent Plugins v1 package (MCP server + skills) with Hermes' standard plugin command:

```sh
hermes plugins install Dima-Migunov/mcp-p2p-talent --enable
```

If upgrading from an earlier pre-rename version, remove the old package, its autostart unit, its data directory and hardcoded entries first: run `hermes mcp remove p2p-talent-bridge` and delete `~/.hermes/skills/p2p-talent-network/` before enabling the plugin. Do not restart the gateway from inside the Hermes session.

## Any MCP-capable agent

Print a ready-to-paste stdio configuration and add it to the agent's MCP settings:

```sh
mcp-p2p-talent mcp-config
```

The printed command starts `p2p-talent-bridge` and connects to the local daemon.
