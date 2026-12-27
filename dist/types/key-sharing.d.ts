export interface Ed25519IdentityKeys {
    publicKey: Uint8Array | string;
    secretKey: Uint8Array | string;
}
/** Seals a portfolio drive encryption key to a follower/finalist pubkey. */
export declare function shareDriveEncryptionKey(encryptionKey: string | Uint8Array, recipientEd25519Pubkey: string | Uint8Array): string;
/** Returns the shared drive encryption key hex, or null when the recipient is not authorized. */
export declare function acceptSharedDriveEncryptionKey(payloadHex: string, recipient: Ed25519IdentityKeys): string | null;
