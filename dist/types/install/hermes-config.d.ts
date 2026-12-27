/**
 * Isolated adapter for Hermes Agent config paths and MCP server registration.
 * Format changes in Hermes are localized to this module.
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
export declare function readHermesConfig(home?: string): Record<string, unknown>;
export declare function registerMcpServer(home: string, serverName: string, entry: McpServerEntry): void;
export declare function unregisterMcpServer(home: string, serverName: string): boolean;
