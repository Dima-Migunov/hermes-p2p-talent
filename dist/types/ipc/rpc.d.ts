import { daemonSocketPath } from '../paths';
export { daemonSocketPath };
export declare class DaemonUnavailableError extends Error {
    readonly code = "DAEMON_UNAVAILABLE";
    constructor(message: string);
}
export declare class RpcError extends Error {
    readonly code: number;
    readonly data?: unknown | undefined;
    constructor(code: number, message: string, data?: unknown | undefined);
}
export type RpcHandler = (params: unknown) => unknown | Promise<unknown>;
export declare class RpcServer {
    readonly socketPath: string;
    private readonly handlers;
    private server?;
    private closing;
    constructor(socketPath: string);
    handle(method: string, handler: RpcHandler): this;
    listen(): Promise<void>;
    close(): Promise<void>;
    private onConnection;
    private handleLine;
}
export declare class RpcClient {
    readonly socketPath: string;
    private readonly timeoutMs;
    constructor(socketPath: string, timeoutMs?: number);
    call<T = unknown>(method: string, params?: unknown): Promise<T>;
}
