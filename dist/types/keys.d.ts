import { keysDir } from './paths';
export { keysDir };
export interface Identity {
    publicKey: Buffer;
    secretKey: Buffer;
    /** Hex-encoded raw Ed25519 public key: the node's network identity. */
    pubkey: string;
}
export interface KeyBackupPayload {
    identity: {
        publicKey: string;
        secretKey: string;
    };
    portfolioDrive?: {
        encryptionKey: string;
    };
}
export declare function identityFilePath(home?: string): string;
export declare function loadOrCreateIdentity(home?: string): Identity;
/** Writes a passphrase-encrypted backup of the node identity and portfolio drive key. */
export declare function exportKeys(home: string, outputPath: string, passphrase: string): {
    outputPath: string;
    pubkey: string;
};
export declare function openKeysBackup(filePath: string, passphrase: string): KeyBackupPayload;
