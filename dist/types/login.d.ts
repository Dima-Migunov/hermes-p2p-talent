import { type PremiumCredential } from './credential';
import { type Db } from './db/database';
export declare const LOGIN_TOKEN_ENV = "HERMES_P2P_TOKEN";
export declare const BILLING_URL_ENV = "HERMES_P2P_BILLING_URL";
export declare const ISSUER_PUBKEYS_ENV = "HERMES_P2P_ISSUER_PUBKEYS";
export declare const DEFAULT_BILLING_URL = "https://api.hermes-p2p.net";
export interface LoginEntitlement {
    premium_credential: PremiumCredential;
    subscription_token: string;
    blind_peers: string[];
}
export interface LoginOptions {
    home?: string;
    billingUrl?: string;
    token?: string;
    env?: NodeJS.ProcessEnv;
    fetchImpl?: typeof fetch;
    openBrowser?: (url: string) => void | Promise<void>;
    timeoutMs?: number;
}
export interface LoginResult extends LoginEntitlement {
    mode: 'headless' | 'browser';
    stored: boolean;
}
export declare function billingUrlFor(home?: string, env?: NodeJS.ProcessEnv): string;
export declare function trustedIssuerPubkeysFor(home?: string, env?: NodeJS.ProcessEnv): string[];
export declare function setMetaValue(db: Db, key: string, value: string, masterKey?: Buffer): void;
export declare function deleteMetaValue(db: Db, key: string): void;
export declare function getMetaValue(db: Db, key: string, masterKey?: Buffer): string | undefined;
export declare function storeEntitlement(db: Db, entitlement: LoginEntitlement, masterKey: Buffer): void;
export declare function parseStoredEntitlement(db: Db, masterKey: Buffer): LoginEntitlement | null;
export declare function exchangeLoginToken(options: {
    billingUrl: string;
    token: string;
    holderPubkey: string;
    fetchImpl?: typeof fetch;
}): Promise<LoginEntitlement>;
export declare function validateLoginEntitlement(raw: Record<string, unknown>): LoginEntitlement;
export declare function loginWithToken(options?: LoginOptions): Promise<LoginResult>;
export declare function defaultOpenBrowser(url: string): void;
export declare function loginWithBrowser(options?: LoginOptions): Promise<LoginResult>;
export declare function loginNode(options?: LoginOptions): Promise<LoginResult>;
