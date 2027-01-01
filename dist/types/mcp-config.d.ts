export interface McpParams {
    command?: string;
    args?: string[];
    env?: Record<string, string>;
}
export interface McpServerEntry {
    command: string;
    args: string[];
    env?: Record<string, string>;
}
export interface ResolveMcpEntryOptions {
    distDir: string;
    home?: string;
    env?: NodeJS.ProcessEnv;
}
export declare function isRecord(value: unknown): value is Record<string, unknown>;
export declare function validateMcpCommand(value: unknown, field: string): string;
export declare function validateMcpArgs(value: unknown, field: string): string[];
export declare function validateMcpEnv(value: unknown, field: string): Record<string, string>;
export declare function validateMcpParams(patch: McpParams): McpParams;
export interface McpInstallFlagValues {
    mcpCommand?: string;
    mcpArg?: string[];
    mcpEnv?: string[];
}
export declare function parseMcpInstallFlags(flags: McpInstallFlagValues): McpParams;
export declare function saveMcpParams(home: string, patch: McpParams): void;
export declare function defaultMcpServerEntry(distDir: string): McpServerEntry;
export declare function resolveMcpServerEntry(options: ResolveMcpEntryOptions): McpServerEntry;
