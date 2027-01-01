export interface UninstallOptions {
    home?: string;
    purge?: boolean;
}
export interface UninstallResult {
    stoppedDaemon: boolean;
    autostartPath: string;
    autostartRemoved: boolean;
    purged: boolean;
    dataRemoved: boolean;
}
export declare function uninstallNode(options?: UninstallOptions): Promise<UninstallResult>;
