export type DaemonEvent = {
    type: 'inbox_message';
    id: string;
    from_pubkey: string;
} | {
    type: 'interview_message';
    session_id: string;
} | {
    type: 'consent_request';
    session_id: string;
} | {
    type: 'consent_recorded';
    session_id: string;
    granted: boolean;
} | {
    type: 'search_candidate';
    search_id: string;
    pubkey: string;
} | {
    type: 'feed_item';
    pubkey: string;
    path: string;
};
export type DaemonEventSink = (event: DaemonEvent) => void;
