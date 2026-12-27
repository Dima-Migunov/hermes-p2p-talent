import { Daemon, type DaemonOptions } from './daemon';
export interface RunningDaemon {
    daemon: Daemon;
    stop(): Promise<void>;
}
export declare function startDaemon(options?: DaemonOptions): Promise<RunningDaemon>;
export declare function runDaemon(options?: DaemonOptions): void;
