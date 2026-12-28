# Messenger History Sync — safe implementation plan

Status: planning only. This branch is based directly on the Production branch and contains documentation only. No Production code, database, token, or Render service has been changed.

## Verified Meta API requirements

The supported Graph API path is the Page Conversations API: list conversations for the Page, then read each conversation's messages.

For Messenger conversations with a Facebook Page, Meta documents:
- A Page access token issued to a person with the Page's `MESSAGING` or `MODERATE` task.
- `pages_manage_metadata`, `pages_read_engagement`, and `pages_messaging`.
- Advanced Access to read conversations with people who do not have a role on the messaging app, Page, or business.

The previously reviewed MRM OAuth scopes include `pages_read_engagement`, but approval/access level must still be confirmed.

Official reference: https://developers.facebook.com/docs/graph-api/reference/page/conversations/

## Proposed workflow

1. Main Admin opens an owner-protected Messenger History Sync screen.
2. First action is Preview only. The server uses the existing connected Page ID and encrypted Page-token helper.
3. Read `/{page-id}/conversations`, following only Meta-provided paging cursors/next URLs. Meta notes time-based pagination is unavailable for this edge.
4. For each conversation, read its messages edge and normalize sender/recipient, message ID, timestamp, text, and supported attachment metadata.
5. Preview reports counts only. Never log/display Page tokens, raw PSIDs, or full private customer message text.
6. A separate explicit Import action writes historical records in bounded database transactions with stable unique keys. Re-running import must not duplicate messages.
7. Historical import must bypass live `saveMessage` side effects: no push notifications, AI replies, outbound messages, webhook acknowledgements, or changes to Admin handoff/assignment.
8. Update each conversation's latest message using original Meta timestamps. Preserve existing notes, tags, assignments, handoff, and AI settings.
9. Support bounded batches, timeouts, rate-limit handling, and resumable cursors; never run an unbounded full sync in one HTTP request.

## Data mapping

- Conversation key: `messenger:<participant-PSID>`, only when the customer participant is unambiguous.
- Message dedupe key: a stable key derived from the Meta message ID.
- Direction: incoming when sender is the customer; outgoing when sender is the connected Page.
- Use Meta's original message timestamp, not import time.
- Attachment-only messages may have empty text. Preserve only supported attachment metadata; do not invent public media URLs.
- Skip and count unknown/system events rather than guessing.

## Safety gates

- Do not enable Import until Meta grants the required access and a read-only preview succeeds.
- Keep the feature Main-Admin-only.
- Keep Production untouched until the owner explicitly authorizes a Production change.
- Initial DB-write verification requires a separate test database/service. Current Free staging has no database; do not repurpose or touch Production DB.
- Mask customer personal information in any review/demo recording.
- Never expose access tokens, app secrets, raw PSIDs, or private customer content in diagnostics.

## Blockers

- Meta App Review for the required permissions is not complete.
- Advanced Access for non-role customer conversations is not confirmed.
- The access level for `pages_read_engagement` must be confirmed.
- Current Free staging has no database, so database-write testing requires a separate authorized test DB.
