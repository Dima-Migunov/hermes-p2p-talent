export interface BootstrapNode {
    host: string;
    port: number;
    /** True for public Holepunch fallback nodes; used as bootstrap when primary entries fail. */
    fallback?: boolean;
}
export interface NodeConfig {
    bootstrap?: BootstrapNode[];
    [key: string]: unknown;
}
export declare function readConfig(home?: string): NodeConfig;
export declare function writeConfig(home: string, config: NodeConfig): void;
