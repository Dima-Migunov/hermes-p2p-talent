export type AutostartPlatform = NodeJS.Platform;
export declare function autostartPath(home: string, platform?: AutostartPlatform): string;
export declare function systemdUnit(nodePath: string, daemonEntry: string): string;
export declare function launchdPlist(nodePath: string, daemonEntry: string): string;
export declare function windowsAutostartScript(nodePath: string, daemonEntry: string): string;
export interface AutostartInstallResult {
    path: string;
    platform: AutostartPlatform;
    activated: boolean;
}
export declare function installAutostart(home: string, daemonEntry: string, options?: {
    platform?: AutostartPlatform;
    activate?: boolean;
}): Promise<AutostartInstallResult>;
export declare function removeAutostart(home: string, options?: {
    platform?: AutostartPlatform;
}): Promise<{
    removed: boolean;
    path: string;
}>;
