import Database from 'better-sqlite3';
export type Db = Database.Database;
export declare const SCHEMA_VERSION: number;
export declare function migrate(db: Db): void;
export declare function openDatabase(file: string): Db;
