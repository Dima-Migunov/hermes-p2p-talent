---
name: p2p-talent-network
description: Main router for the P2P Talent network. Use for the user's professional talent profile (including "my profile" and "show my profile") and for candidate search, recruiting, posts/feed, subscriptions, and demo interviews. Maps requests to the profile-builder, candidate-agent, recruiter-agent, feed-curator, and sandbox-trainer skills.
---

# P2P Talent Network — Skill Router

Use this router whenever the user works with their decentralized professional profile, searches for candidates, publishes posts, manages subscriptions, or tests a profile against demo agents. When the user says "my profile" or asks to show their profile in a career/talent context, assume they mean this P2P Talent profile, not a generic agent profile.

All network actions go through the `p2p-talent-bridge` MCP tools: `node_status`, `get_profile`, `publish_card`, `sync_portfolio_drive`, `search_start`, `search_status`, `search_stop`, `fetch_portfolio`, `follow_peer`, `unfollow_peer`, `get_feed_updates`, `interview_open`, `interview_send`, `interview_poll`, `interview_record_consent`, `inbox_get`, `connect_blind_peer`.

## Routing table

| User request | Use skill |
| --- | --- |
| "Show my profile", "my profile", "what is in my profile" | call `get_profile` with `include_content: true` and present the card + portfolio; do not inspect local node data files or package files |
| "Improve my profile", "review my profile", "make my profile better", "audit my profile" | `profile-builder` — load with `get_profile`, audit, propose diff, wait for confirmation, then `sync_portfolio_drive` + `publish_card` |
| "Create my profile", "update my resume/company card", "publish my experience" | `profile-builder` |
| "Find candidates", "hire someone", "search for a specialist", "build a shortlist" | `recruiter-agent` |
| "Publish a post/case", "follow/unfollow an author", "give me a digest" | `feed-curator` |
| "Test my profile", "sandbox", "demo interview", "try before going live" | `sandbox-trainer` |
| Incoming interview, offer, request, contact-detail question | `candidate-agent` |
| Owner consent decision to allow or decline a pending interview | `candidate-agent` — records it with `interview_record_consent` |

## Rules

- Start with `node_status` when the user asks about node state or setup.
- Never invent network results: always call the MCP tools and report what they return.
- Candidate privacy: contact details are never disclosed without explicit owner consent; route such interactions through `candidate-agent`.
- Owner consent decisions for pending interviews are recorded only by `candidate-agent` through `interview_record_consent`; no other skill records consent.
- Recruiter searches are continuous and stop only on an explicit user stop command; followed through `recruiter-agent`.
- Every demo/sandbox interaction must show the `[Sandbox / Demo]` label.
