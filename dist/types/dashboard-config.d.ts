export declare const DEFAULT_DASHBOARD_HOST = "127.0.0.1";
export declare const DEFAULT_DASHBOARD_PORT = 0;
export interface DashboardConfig {
    host: string;
    port: number;
    url?: string;
}
export interface DashboardConfigPatch {
    host?: string;
    port?: number;
    url?: string;
}
export interface ResolveDashboardConfigOptions {
    home?: string;
    env?: NodeJS.ProcessEnv;
}
export interface DashboardInstallFlagValues {
    dashboardHost?: string;
    dashboardPort?: string;
    dashboardUrl?: string;
}
export declare function validateDashboardHost(value: unknown, field: string): string;
export declare function validateDashboardUrl(value: unknown, field: string): string;
export declare function parseDashboardPort(value: string, field: string): number;
export declare function validateDashboardPort(value: unknown, field: string): number;
export declare function validateDashboardConfig(patch: DashboardConfigPatch): DashboardConfigPatch;
export declare function parseDashboardInstallFlags(flags: DashboardInstallFlagValues): DashboardConfigPatch;
export declare function saveDashboardConfig(home: string, patch: DashboardConfigPatch): void;
export declare function resolveDashboardConfig(options?: ResolveDashboardConfigOptions): DashboardConfig;
