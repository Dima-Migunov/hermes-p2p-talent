export declare function readDaemonPid(home?: string): number | null;
export declare function isProcessAlive(pid: number): boolean;
export declare function isDaemonRunning(home?: string): Promise<boolean>;
export declare function waitForDaemon(home?: string, timeoutMs?: number): Promise<void>;
export declare function startDaemonDetached(home: string, daemonEntry: string): number;
/** Stops the daemon recorded in daemon.pid and waits until its socket stops answering. */
export declare function stopDaemon(home?: string, timeoutMs?: number): Promise<boolean>;
