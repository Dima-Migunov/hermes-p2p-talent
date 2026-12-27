import { type ResolveMasterKeyOptions } from './keystore';
export declare function readPassphraseFromStdin(): string;
export declare function promptHidden(promptText: string): Promise<string>;
export declare function obtainPassphrase(options: {
    stdin?: boolean;
    envNames: string[];
    prompt: string;
    confirm?: boolean;
}): Promise<string>;
export declare function withUnlockRetry<T>(home: string, options: {
    stdin?: boolean;
    envName?: string;
    action: () => Promise<T> | T;
}): Promise<T>;
export declare function unlockMasterKey(home: string, options?: {
    passphrase?: string;
    stdin?: boolean;
}): Promise<{
    unlocked: true;
    via: string;
}>;
export type { ResolveMasterKeyOptions };
