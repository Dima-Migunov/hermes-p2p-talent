export declare const MASTER_KEY_BYTES = 32;
export declare const PASSPHRASE_ENV = "HERMES_P2P_PASSPHRASE";
export declare const BACKUP_PASSPHRASE_ENV = "HERMES_P2P_BACKUP_PASSPHRASE";
export declare const DISABLE_AUTO_WRAPPER_ENV = "HERMES_P2P_DISABLE_AUTO_WRAPPER";
export declare class KeystoreLockedError extends Error {
    readonly code = "KEYSTORE_LOCKED";
}
export declare class KeystoreAuthError extends Error {
    readonly code = "KEYSTORE_AUTH_FAILED";
}
export declare function isKeystoreLockedError(error: unknown): error is KeystoreLockedError;
export declare function isKeystoreAuthError(error: unknown): error is KeystoreAuthError;
export interface SealedBox {
    nonce: string;
    ciphertext: string;
}
export interface PassphraseBox extends SealedBox {
    kdf: 'argon2id';
    salt: string;
    opslimit: number;
    memlimit: number;
}
export declare function validateMasterKey(key: Uint8Array): Buffer;
export declare function randomMasterKey(): Buffer;
export declare function sealWithMasterKey(key: Buffer, plaintext: Uint8Array, aad: string): SealedBox;
export declare function openWithMasterKey(key: Buffer, box: SealedBox, aad: string): Buffer;
/** Encrypts a UTF-8 string into `enc:v1:<nonce>:<ciphertext>` for SQLite columns. */
export declare function encryptString(key: Buffer, plaintext: string, aad: string): string;
/** Decrypts `enc:v1:` values; legacy plaintext values are returned unchanged. */
export declare function decryptString(key: Buffer, stored: string, aad: string): string;
export declare function isEncryptedString(value: string): boolean;
export declare function sealWithPassphrase(passphrase: string, plaintext: Uint8Array, aad: string): PassphraseBox;
export declare function openWithPassphrase(passphrase: string, box: PassphraseBox, aad: string): Buffer;
export declare function keystorePath(home: string): string;
export declare function readKeystoreEntry(home: string, name: string, masterKey: Buffer): Buffer | null;
export declare function writeKeystoreEntry(home: string, name: string, plaintext: Uint8Array, masterKey: Buffer): void;
export declare function systemWrapperPath(home: string): string;
export declare function passphraseWrapperPath(home: string): string;
export declare function storePassphraseWrapper(home: string, key: Buffer, passphrase: string): void;
export declare function loadPassphraseWrapper(home: string, passphrase: string): Buffer;
export declare function runtimeMasterKeyPath(home: string): string;
export declare function writeRuntimeMasterKey(home: string, key: Buffer): void;
export declare function readRuntimeMasterKey(home: string): Buffer | null;
export declare function clearRuntimeMasterKey(home: string): void;
export interface ResolveMasterKeyOptions {
    /** Create a new master key and wrapper when none exists. */
    create?: boolean;
    passphrase?: string;
    /** Skip runtime cache (used by tests and wrapper verification). */
    ignoreRuntime?: boolean;
    /** Do not write an unlocked master key to the runtime cache. */
    skipRuntimeCache?: boolean;
}
export interface ResolvedMasterKey {
    key: Buffer;
    via: 'runtime' | 'systemd-creds' | 'keyring' | 'passphrase' | 'created';
}
export declare function resolveMasterKeyInfo(home: string, options?: ResolveMasterKeyOptions): ResolvedMasterKey;
export declare function resolveMasterKey(home: string, options?: ResolveMasterKeyOptions): Buffer;
/** Writes an already-unlocked master key to runtime cache and provisioned wrappers. */
export declare function provisionMasterKey(home: string, key: Buffer, passphrase?: string): 'systemd-creds' | 'keyring' | 'passphrase' | null;
/** Clears key material from a buffer when it is no longer needed. */
export declare function wipeKey(key: Buffer): void;
