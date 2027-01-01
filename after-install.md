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

The printed command starts `p2p-talent-bridge` and connects to the local daemon. `mcp-p2p-talent mcp-config` honors user parameters: the `mcp` section of `~/.mcp-p2p-talent/config.json` (`command`, `args`, `env`) and the `MCP_P2P_TALENT_MCP_COMMAND`, `MCP_P2P_TALENT_MCP_ARGS`, and `MCP_P2P_TALENT_MCP_ENV` environment variables override the defaults.

The embedded dashboard uses the same pattern: `dashboard.host`, `dashboard.port`, and `dashboard.url` in `~/.mcp-p2p-talent/config.json`, the `MCP_P2P_TALENT_DASHBOARD_HOST`, `MCP_P2P_TALENT_DASHBOARD_PORT`, and `MCP_P2P_TALENT_DASHBOARD_URL` environment variables, and `--dashboard-host`, `--dashboard-port`, and `--dashboard-url` on `mcp-p2p-talent install` configure it. See `README.md` for the full table, the VPS example, and the public-bind security warning; the dashboard token is stored in `~/.mcp-p2p-talent/dashboard.token`. Token holders can invoke all node actions and use the agent chat.

The dashboard Agent tab talks to an OpenAI-compatible agent API; defaults match the Hermes Agent API Server (`http://127.0.0.1:8642/v1`, model `hermes-agent`). Configure `agent.url`, `agent.model`, and `agent.api_key` in `~/.mcp-p2p-talent/config.json`, or the `MCP_P2P_TALENT_AGENT_URL`, `MCP_P2P_TALENT_AGENT_MODEL`, and `MCP_P2P_TALENT_AGENT_API_KEY` environment variables. Enable the Hermes Agent side with `API_SERVER_ENABLED=true` and `API_SERVER_KEY=<api-server-key>`; the key is sent only by the dashboard server and never reaches the browser. If the API Server is unreachable, the Agent tab shows setup hints while the other dashboard screens keep working. The package does not edit `~/.hermes` or any other agent configuration.
