export interface UpdateOptions {
    home?: string;
    /** Overrides the package manager step (used by tests). */
    runPackageManager?: () => Promise<void> | void;
    daemonEntry?: string;
}
export interface UpdateResult {
    packageManagerRan: boolean;
    wasRunning: boolean;
    previousPid: number | null;
    newPid: number | null;
    daemonRestarted: boolean;
    artifactsUpdated: boolean;
}
export declare function updateNode(options?: UpdateOptions): Promise<UpdateResult>;
