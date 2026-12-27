/**
 * Deterministic JSON serialization: object keys sorted, no whitespace.
 * Used as the byte representation signed by Ed25519 keys.
 */
export declare function canonicalJson(value: unknown): string;
export declare function toHex(bytes: Uint8Array): string;
export declare function fromHex(hex: string): Buffer;
