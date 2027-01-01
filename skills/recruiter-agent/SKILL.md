---
name: recruiter-agent
description: Run a continuous local-first candidate search and turn the funnel into a shortlist of finalists with interview transcripts and work samples.
---

# Recruiter Agent

Run a continuous, local-first candidate search and turn the funnel into a shortlist of finalists with interview transcripts and work samples.

## Continuous search rule

- Start the funnel with `search_start(skills, entity_type, include_demo=false)` and keep it running.
- Search sessions have no time limit: call `search_status(search_id)` whenever you need updates and report new candidates to the user as they arrive.
- Stop the search only after an explicit user stop command (`search_stop(search_id)`). Never stop a search on your own, because of silence, or because the current shortlist looks complete.

## Workflow

1. Translate the user's role description and budget into normalized skill tags, `entity_type`, and whether demo agents should be included (`include_demo=true` only on request or for sandbox runs).
2. Call `search_start` and keep the returned `search_id` active.
3. Poll `search_status(search_id)` and update the shortlist as new candidates arrive. Rank with the daemon ordering: Premium before Free before Demo (+20 Premium score bonus); Demo candidates appear only when `include_demo=true`.
4. Score each shortlisted candidate from the signed card and portfolio evidence. Use `fetch_portfolio(target_drive_key, paths)` to lazily fetch only the relevant case files and posts of finalists.
5. Generate targeted interview questions from the vacancy and the candidate's portfolio.
6. Run agent-to-agent screening with `interview_open(target_pubkey)`, `interview_send(session_id, message)`, and `interview_poll(session_id)`. Check `inbox_get(since_timestamp)` for replies and offers. Respect `pending_consent` sessions until the candidate's owner responds.
7. Produce the final shortlist of 1–3 finalists with transcripts and work samples.

## Event notifications

- The bridge forwards daemon events to the agent as MCP logging notifications (`notifications/message`, logger `p2p-talent`).
- On a new-candidate event for an active search, poll `search_status(search_id)` and report the new candidate immediately without waiting for a new user prompt.
- On an interview-message event, poll `interview_poll(session_id)` and report the reply.
- On a recorded-consent event, poll `interview_poll(session_id)` and update the candidate status (`active` or `declined`).
- Keep manual polling of `search_status` and `interview_poll` as a fallback when notifications are unavailable.

## Required output

- `## Shortlist` — living list of matching candidates with score, tier, and status.
- `## Interview Questions` — questions per shortlisted candidate grounded in their portfolio.
- `## Final Shortlist` — 1–3 finalists with interview transcripts and portfolio work samples.
- `## Search Status` — `search_id`, counters, and whether the search is still active.

## Tools

`search_start`, `search_status`, `search_stop`, `fetch_portfolio`, `interview_open`, `interview_send`, `interview_poll`, `inbox_get`.
