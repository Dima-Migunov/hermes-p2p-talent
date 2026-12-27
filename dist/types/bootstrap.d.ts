import { type BootstrapNode } from './config';
export type { BootstrapNode };
export declare const DHT_PORT = 49737;
export declare const PROJECT_BOOTSTRAP_NODES: readonly BootstrapNode[];
export declare const PUBLIC_BOOTSTRAP_NODES: readonly BootstrapNode[];
export declare function defaultBootstrapNodes(): BootstrapNode[];
export declare function loadBootstrapNodes(home?: string): BootstrapNode[];
export declare function saveBootstrapNodes(home: string, nodes: readonly BootstrapNode[]): void;
/**
 * Inserts a custom node after existing primary entries and before the public
 * fallback entries, so it is attempted in configured order before fallback.
 */
export declare function addBootstrapNode(nodes: readonly BootstrapNode[], entry: BootstrapNode): BootstrapNode[];
export type ReachabilityProbe = (node: BootstrapNode) => Promise<boolean>;
/**
 * Returns primary bootstrap nodes in configured order when at least one
 * answers; otherwise falls back to the public nodes.
 */
export declare function resolveBootstrapOrder(nodes: readonly BootstrapNode[], reachable: ReachabilityProbe): Promise<BootstrapNode[]>;
export declare function probeBootstrapNode(node: BootstrapNode, timeoutMs?: number): Promise<boolean>;
