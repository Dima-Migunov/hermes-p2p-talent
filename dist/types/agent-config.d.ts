export declare const DEFAULT_AGENT_URL = "http://127.0.0.1:8642/v1";
export declare const DEFAULT_AGENT_MODEL = "hermes-agent";
export interface AgentConfig {
    url: string;
    model: string;
    api_key?: string;
}
export interface ResolveAgentConfigOptions {
    home?: string;
    env?: NodeJS.ProcessEnv;
}
export declare function validateAgentUrl(value: unknown, field: string): string;
export declare function validateAgentModel(value: unknown, field: string): string;
export declare function validateAgentApiKey(value: unknown, field: string): string;
export declare function resolveAgentConfig(options?: ResolveAgentConfigOptions): AgentConfig;
