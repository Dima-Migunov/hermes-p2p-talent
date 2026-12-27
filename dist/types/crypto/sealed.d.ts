export declare function ed25519PublicKeyToCurve25519(publicKey: Uint8Array | string): Buffer;
export declare function ed25519SecretKeyToCurve25519(secretKey: Uint8Array | string): Buffer;
/** Anonymous sealed box (crypto_box_seal) to a recipient Ed25519 public key. */
export declare function sealBox(plaintext: Uint8Array | string, recipientEd25519Pubkey: Uint8Array | string): Buffer;
/** Opens a sealed box with the recipient's Ed25519 keypair; null if not the recipient. */
export declare function openSealedBox(ciphertext: Uint8Array | string, recipientEd25519Pubkey: Uint8Array | string, recipientEd25519SecretKey: Uint8Array | string): Buffer | null;
