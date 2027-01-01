import { type DaemonConfigPatch } from '../daemon-config';
import { type DashboardConfigPatch } from '../dashboard-config';
import { type McpParams } from '../mcp-config';
export interface InstallOptions {
    home?: string;
    /** Directory containing built daemon.js. */
    distDir: string;
    startDaemon?: boolean;
    activateAutostart?: boolean;
    mcp?: McpParams;
    dashboard?: DashboardConfigPatch;
    daemon?: DaemonConfigPatch;
}
export interface InstallResult {
    home: string;
    pubkey: string;
    daemonEntry: string;
    autostartPath: string;
    bootstrap: string[];
    daemonStarted: boolean;
    dashboardUrl?: string;
    nextSteps: string[];
}
export interface InstallMeta {
    version: number;
    installed_at: string;
    daemonEntry: string;
    distDir: string;
}
export declare function installMetaPath(home?: string): string;
export declare function readInstallMeta(home?: string): InstallMeta | undefined;
export declare function installNode(options: InstallOptions): Promise<InstallResult>;
