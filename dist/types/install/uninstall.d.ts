export interface UninstallOptions {
    home?: string;
    purge?: boolean;
}
export interface UninstallResult {
    stoppedDaemon: boolean;
    autostartPath: string;
    autostartRemoved: boolean;
    mcpRegistrationRemoved: boolean;
    bridgeFilesRemoved: boolean;
    skillsRemoved: boolean;
    purged: boolean;
    dataRemoved: boolean;
}
export declare function uninstallNode(options?: UninstallOptions): Promise<UninstallResult>;
