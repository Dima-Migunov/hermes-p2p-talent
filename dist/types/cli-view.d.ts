import type { Command } from 'commander';
import type { ProfileCard } from './card';
import type { NodeStatus } from './daemon/status';
import type { FeedUpdate } from './feed';
import type { DaemonEvent } from './events';
import type { InboxMessageView } from './inbox';
import type { InterviewSessionView } from './interview';
import type { SearchSessionView, SearchStatusView } from './search';
export interface ProfileFileView {
    path: string;
    size: number;
    published_at?: number;
    content?: string;
    encoding?: 'utf8' | 'base64';
}
export interface ProfileView {
    pubkey: string;
    card: ProfileCard | null;
    drive_key: string | null;
    files: ProfileFileView[];
}
export declare function callDaemon<T = unknown>(method: string, params?: unknown, home?: string): Promise<T>;
export declare function formatStatus(status: NodeStatus): string;
export declare function formatProfile(profile: ProfileView): string;
export declare function formatInbox(messages: InboxMessageView[]): string;
export declare function formatSearchList(searches: SearchSessionView[]): string;
export declare function formatSearchStatus(status: SearchStatusView): string;
export declare function formatFeedUpdates(updates: FeedUpdate[]): string;
export declare function formatSession(session: InterviewSessionView): string;
export declare function formatEvent(event: DaemonEvent): string;
export declare function registerViewCommands(program: Command): void;
