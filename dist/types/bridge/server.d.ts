import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
export interface BridgeRpc {
    call<T = unknown>(method: string, params?: unknown): Promise<T>;
    subscribe?(onEvent: (params: unknown) => void): Promise<() => void>;
}
export interface BridgeOptions {
    socketPath?: string;
    rpc?: BridgeRpc;
}
export declare function createBridgeServer(options?: BridgeOptions): McpServer;
export declare function runBridge(): Promise<void>;
