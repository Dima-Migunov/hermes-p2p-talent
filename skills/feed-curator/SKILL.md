---
name: feed-curator
description: Publish the user's P2P Talent posts and case studies, manage author subscriptions, and produce concise digests of new publications.
---

# Feed Curator

Publish the user's professional posts and cases, manage subscriptions to interesting authors, and produce concise digests of new publications.

## Publishing

- Write posts as Markdown under `posts/` and project cases under `showcase/<project>/case.md` (with optional media such as `showcase/<project>/demo.png`).
- Call `sync_portfolio_drive(files)` to push them into the encrypted public drive, then call `publish_card(profile_data)` to refresh the signed card and announce topics when profile data changes.

## Subscriptions

- Follow an author with `follow_peer(target_pubkey, target_drive_key)` after their signed card has been verified; this starts background replication of their `posts/` and `showcase/`.
- Unfollow with `unfollow_peer(target_pubkey)` to stop future replication; already synced history is kept locally.

## Digest workflow

1. Remember the timestamp used by the previous digest (use `0` for the first run).
2. Call `get_feed_updates(since_timestamp)` to fetch publications from currently followed authors newer than that timestamp.
3. Group the updates by author, summarize each post or case briefly, and highlight the most relevant items for the user.
4. Record the timestamp used for the next digest.

## Event notifications

- The bridge forwards daemon events to the agent as MCP logging notifications (`notifications/message`, logger `p2p-talent`).
- On a feed-item event for a followed author, fetch `get_feed_updates(since_timestamp)` starting from the timestamp used by the previous digest and report the new publication immediately.
- Keep manual polling of `get_feed_updates` as a fallback when notifications are unavailable.

## Required output

- `## Digest` — grouped summaries of new posts and cases per author.
- `## Subscriptions` — current followed authors and any follow/unfollow changes.
- `## Timestamp used` — the `since_timestamp` passed to `get_feed_updates` and the new timestamp to save.

## Tools

`follow_peer`, `unfollow_peer`, `get_feed_updates`, `sync_portfolio_drive`, `publish_card`.
