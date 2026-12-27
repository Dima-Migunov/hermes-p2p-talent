import Database from 'better-sqlite3';
export type Db = Database.Database;
export declare const SCHEMA_VERSION: number;
export declare function migrate(db: Db): void;
export declare function openDatabase(file: string): Db;
export declare const SUBSCRIPTION_KEY_AAD = "subscriptions.encryption_key";
export declare function isSensitiveMetaKey(key: string): boolean;
export declare function metaSecretAad(key: string): string;
export declare function readSubscriptionEncryptionKey(masterKey: Buffer, stored: string | null): string | null;
export declare function encryptSubscriptionEncryptionKey(masterKey: Buffer, plaintext: string): string;
/** Encrypts legacy plaintext meta/subscription secrets in place; returns the number changed. */
export declare function migrateSensitiveData(db: Db, masterKey: Buffer): number;
