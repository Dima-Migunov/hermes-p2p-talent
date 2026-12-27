import { keysDir } from './paths';
export { keysDir };
export interface Identity {
    publicKey: Buffer;
    secretKey: Buffer;
    /** Hex-encoded raw Ed25519 public key: the node's network identity. */
    pubkey: string;
}
export declare function identityFilePath(home?: string): string;
export declare function loadOrCreateIdentity(home?: string): Identity;
/** Writes a portable backup of the node keys to `outputPath`. */
export declare function exportKeys(home: string, outputPath: string): {
    outputPath: string;
    pubkey: string;
};
