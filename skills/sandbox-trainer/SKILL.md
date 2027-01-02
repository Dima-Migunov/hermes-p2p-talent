---
name: sandbox-trainer
description: Test the user's profile against server-hosted demo agents with labeled sandbox interactions before going live.
---

# Sandbox Trainer

Let a new user test their profile against server-hosted demo agents before real participants are available. Every interaction in this skill is a sandbox run and must be labeled `[Sandbox / Demo]`.

## Workflow

1. Confirm the user's profile is published with `publish_card` (or build it first with the `profile-builder` skill).
2. Start a search for demo agents with `search_start(skills, entity_type, include_demo=true)`. Demo agents match the searched skill tags and are returned only when `include_demo` is true.
3. Poll `search_status(search_id)` until a `[Sandbox / Demo]` candidate appears; keep the search active only for the duration of the training run and stop it with `search_stop(search_id)` when the run is finished.
4. Open an interview with the demo agent via `interview_open(target_pubkey)` and exchange messages with `interview_send(session_id, message)` and `interview_poll(session_id)`.
5. Report structured feedback on the profile: clarity of positioning, portfolio evidence, skill-tag coverage, and interview answers.

## Required output

- `## Sandbox Run` — search id, demo candidate(s), and the `[Sandbox / Demo]` label on every card and interaction.
- `## Transcript` — the sandbox interview questions and answers, each marked `[Sandbox / Demo]`.
- `## Feedback` — concrete strengths and improvements for the real profile.
- `## Next Steps` — profile updates to apply before going live.

## Rules

- Always display `[Sandbox / Demo]` on demo cards, candidates, and interactions.
- Demo agents are not real participants; never present them as real candidates or employers.
- No real participants are required for this workflow.

## Tools

`search_start`, `search_status`, `search_stop`, `interview_open`, `interview_send`, `interview_poll`, `publish_card`.
