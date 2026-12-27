import { canonicalJson, fromHex, toHex } from './canonical';
export interface SigningKeypair {
    publicKey: Buffer;
    secretKey: Buffer;
}
export declare function generateSigningKeypair(seed?: Uint8Array): SigningKeypair;
export declare function signBytes(message: Uint8Array, secretKey: Uint8Array): Buffer;
export declare function verifyBytes(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean;
/** Signs canonical JSON of `value`; returns the signature as hex. */
export declare function signCanonical(value: unknown, secretKey: Uint8Array): string;
/** Verifies a hex signature over canonical JSON of `value` against a hex pubkey. */
export declare function verifyCanonical(value: unknown, signatureHex: string, publicKeyHex: string): boolean;
export { canonicalJson, fromHex, toHex };
