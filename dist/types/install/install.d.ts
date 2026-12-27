export interface InstallOptions {
    home?: string;
    /** Directory containing built daemon.js and p2p-talent-bridge.js. */
    distDir: string;
    startDaemon?: boolean;
    activateAutostart?: boolean;
}
export interface InstallResult {
    home: string;
    pubkey: string;
    daemonEntry: string;
    bridgePath: string;
    skillsDir: string;
    autostartPath: string;
    bootstrap: string[];
    daemonStarted: boolean;
}
export interface InstallMeta {
    version: number;
    installed_at: string;
    daemonEntry: string;
    distDir: string;
    bridgePath: string;
}
export declare function installMetaPath(home?: string): string;
export declare function readInstallMeta(home?: string): InstallMeta | undefined;
export declare function installNode(options: InstallOptions): Promise<InstallResult>;
