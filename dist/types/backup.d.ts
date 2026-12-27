import { type PassphraseBox } from './keystore';
declare const BACKUP_FORMAT = "hermes-p2p-talent-backup";
export interface BackupFile {
    format: typeof BACKUP_FORMAT;
    version: 1;
    created_at: string;
    encryption: PassphraseBox;
}
/** Encrypts the node data directory (minus runtime socket/pid) into one password-protected file. */
export declare function exportBackup(home: string, outputPath: string, passphrase: string): {
    outputPath: string;
    files: string[];
    bytes: number;
};
/** Restores a backup created by exportBackup; previous data dir is kept under a sibling name. */
export declare function importBackup(home: string, inputPath: string, passphrase: string): {
    restoredFiles: string[];
    previousBackupPath: string | null;
    masterKeyVia: string | null;
};
export {};
