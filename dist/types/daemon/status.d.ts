export interface NodeStatus {
    pubkey: string;
    topics: string[];
    peers: string[];
    version: string;
    premium: boolean;
    dashboard_url?: string;
}
export interface NodeStatusInput {
    pubkey: string;
    topics: readonly string[];
    peers: readonly string[];
    premium: boolean;
    version?: string;
    dashboardUrl?: string;
}
export declare function buildNodeStatus(input: NodeStatusInput): NodeStatus;
