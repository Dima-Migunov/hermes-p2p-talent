export interface DaemonConfigPatch {
    socket?: string;
}
export interface ResolveDaemonSocketOptions {
    home?: string;
    env?: NodeJS.ProcessEnv;
}
export declare function validateDaemonSocket(value: unknown, field: string): string;
export declare function validateDaemonConfig(patch: DaemonConfigPatch): DaemonConfigPatch;
export declare function parseDaemonSocketFlag(value: string): string;
export declare function saveDaemonSocket(home: string, socket: string): void;
export declare function resolveDaemonSocketPath(options?: ResolveDaemonSocketOptions): string;
