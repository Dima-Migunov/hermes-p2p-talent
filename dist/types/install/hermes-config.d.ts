/**
 * Isolated adapter for Hermes Agent config paths and MCP server registration.
 * Hermes stores MCP servers in `mcp_servers` inside `~/.hermes/config.yaml`; edits are
 * textual so the rest of the user's YAML (comments, ordering) is preserved.
 */
export declare function hermesConfigPath(home?: string): string;
export declare function mcpServersDir(home?: string): string;
export declare function bridgeInstallDir(home?: string): string;
export declare function installedBridgePath(home?: string): string;
export declare function skillsInstallDir(home?: string): string;
export interface McpServerEntry {
    command: string;
    args: string[];
}
export declare function registerMcpServer(home: string, serverName: string, entry: McpServerEntry): void;
export declare function unregisterMcpServer(home: string, serverName: string): boolean;
