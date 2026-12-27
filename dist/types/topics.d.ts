export declare const NETWORK_PREFIX = "hermes-net-v1";
export declare function normalizeTag(tag: string): string;
export declare function normalizeTags(tags: readonly string[]): string[];
export declare function skillTopic(tag: string): Buffer;
export declare function skillTopicHex(tag: string): string;
export declare function registryTopic(): Buffer;
export declare function registryTopicHex(): string;
