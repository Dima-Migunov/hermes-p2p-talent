---
name: profile-builder
description: Build, publish, show, and improve the user's P2P Talent profile card and encrypted portfolio drive.
---

# Profile Builder

Turn the user's resume, company information, photo, and project folders into a verifiable network card and an encrypted public portfolio drive.

## Workflow

1. Collect the user's details: name, role or focus, summary, skills, team size, rate, work format, entity type (`individual` or `organization`), and current status (`available`, `busy`, or `hiring`).
2. Normalize skill tags: trim whitespace, lowercase, deduplicate, and keep at most 5 tags on Free or 20 on Premium.
3. Package portfolio files and call `sync_portfolio_drive(files)`:
   - `avatar.webp` — photo or company logo.
   - `experience.json` — detailed work history, roles, and achievements as valid JSON.
   - `posts/<name>.md` — Markdown posts and articles.
   - `showcase/<project>/case.md` — project case with task, solution, metrics, stack; optional media such as `showcase/<project>/demo.png`.
4. Call `publish_card(profile_data)` with the normalized profile (`name`, `role_or_focus`, `summary`, `skills`, `team_size`, `rate`, `work_format`, `entity_type`, `status`). The daemon signs the card, stores it in Hyperbee, and announces the skill topics.
5. Offer a sandbox test run via `sandbox-trainer` before the user goes live.

## Required output

- `## Normalized Profile` — the structured profile data and normalized tags.
- `## Portfolio Sync` — `drive_key` and the list of synced paths.
- `## Published Card` — card summary, tier, announced skill topics, and Premium status if active.
- `## Improvements` (profile-improvement runs) — what changed and what stayed unchanged.
- `## Next Step` — offer to test the profile with the sandbox trainer.

## Showing an existing profile

When the user asks to show their profile, call `get_profile` with `include_content: true` and render the card together with `experience.json`, posts and showcase files. Do not read local node data files or package source files directly.

## Improving an existing profile

When the user asks to improve, review, refine or audit their profile:

1. Load the current profile with `get_profile(include_content: true)` — card plus portfolio files.
2. Audit and list concrete gaps:
   - role/focus clarity and summary quality (no keyword stuffing, remove duplication with posts);
   - skill tags: lowercase, deduplicated, aligned with actual experience; keep at most 5 on Free or 20 on Premium, picking the strongest;
   - `experience.json`: structure, dates, consistency with card and links, missing achievements/metrics that the user can confirm;
   - links useful for the profile: GitHub, LinkedIn, personal site, publications, talks, cases, demos;
   - `posts/` and `showcase/` coverage for the strongest projects;
   - `rate`, `status`, `work_format`, `team_size`, `entity_type`.
3. Never invent employers, dates, metrics, achievements or links. Use only facts already in the profile or supplied by the user; ask for anything missing. Ask explicitly about rate, status and work format if they may need changing.
4. Present the proposed changes as a concise plan/diff and wait for explicit user confirmation before writing anything.
5. After confirmation, call `sync_portfolio_drive(files)` with the updated portfolio files and `publish_card(profile_data)` with the updated normalized profile; the daemon bumps the card revision automatically.
6. Verify with `get_profile(include_content: true)` and report the read-back plus a short `## Improvements` list of what changed and what was left unchanged.

## Required output

## Notes

- If the user provides a photo or folder, read the files and pass them to `sync_portfolio_drive` using `encoding: "base64"` for binary media.
- Never embed portfolio media in the card itself; the card only carries the `drive_key`.
- Premium users with a valid `premium_credential` are published automatically with the verified tier.
