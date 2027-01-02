import type { DaemonEvent } from '../events';
import { DashboardTokenStore } from './token';
import { DASHBOARD_HTML } from './ui';
export { DASHBOARD_HTML };
export declare const DASHBOARD_HOST = "127.0.0.1";
export declare const DASHBOARD_HELPER_METHODS: readonly ["search_list", "inbox_send", "interview_list", "interview_transcript", "interview_list_pending", "subscription_list"];
export declare const DASHBOARD_ALLOWED_METHODS: Set<string>;
export declare const AGENT_SYSTEM_INSTRUCTION = "You are the assistant embedded in the owner's P2P Talent node dashboard. The user is the node owner. Use the P2P Talent MCP tools for node actions, and ask the owner to confirm before publishing the profile card, syncing portfolio files, sending messages, following peers, or connecting a Blind Peer.";
export declare const AGENT_SETUP_HINT = "Enable the agent API Server (for Hermes Agent: API_SERVER_ENABLED=true, API_SERVER_KEY) and configure agent.url, agent.model, agent.api_key or MCP_P2P_TALENT_AGENT_URL, MCP_P2P_TALENT_AGENT_MODEL, MCP_P2P_TALENT_AGENT_API_KEY.";
export type DashboardDispatch = (method: string, params?: unknown) => unknown | Promise<unknown>;
export type DashboardEventSubscription = (onEvent: (event: DaemonEvent) => void) => (() => void) | Promise<() => void>;
export interface DashboardServerOptions {
    home: string;
    dispatch: DashboardDispatch;
    port?: number;
    host?: string;
    tokenStore?: DashboardTokenStore;
    env?: NodeJS.ProcessEnv;
    subscribeEvents?: DashboardEventSubscription;
    eventsKeepaliveMs?: number;
}
export interface DashboardServerHandle {
    url: string;
    port: number;
    tokenPath: string;
    close(): Promise<void>;
}
export declare function startDashboardServer(options: DashboardServerOptions): Promise<DashboardServerHandle>;
