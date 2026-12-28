# Messenger History Sync — safe implementation plan

Status: planning branch only. No Production code, database, token, or Render service has been changed.

## Verified Meta API requirements

The Page Conversations API is the supported Graph API path for listing Messenger conversations and then reading each conversation's messages.

For Messenger conversations with a Facebook Page, Meta currently documents these requirements:

- A Page access token issued to a person with the Page's `MESSAGING` or `MODERATE` task.
- `pages_manage_metadata`
- `pages_read_engagement`
- `pages_messaging`
- Advanced Access to access conversations with people who do not have a role on the messaging app, Page, or business.

The current MRM OAuth scope list must therefore be checked for `pages_read_engagement`; the previously reviewed scope list contained `pages_show_list,pages_read_engagement,pages_manage_metadata,pages_messaging`, but approval/access level still needs confirmation.

Official reference: https://developers.facebook.com/docs/graph-api/reference/page/conversations/

## Proposed safe workflow

1. Main Admin opens an owner-protected Messenger History Sync screen.
2. First action is **Preview only**. The server reads the connected Page ID and its encrypted Page token using the existing token helper.
3. Server requests `/{page-id}/conversations` and follows only Meta-provided paging cursors/next URLs. It does not use time-based pagination (not supported for this edge).
4. For each conversation, server reads the messages edge and normalizes sender/recipient, message ID, timestamp, text, and supported attachment metadata.
5. Preview reports counts only (conversations found, messages found, skipped/unsupported items). It must not expose Page tokens, raw PSIDs, or full customer message text in logs.
6. A separate explicit **Import** action writes historical records in a database transaction using idempotent keys. Re-running the import must not duplicate messages.
7. Historical imports must bypass the live `saveMessage` side effects: no push notifications, no AI reply, no outbound message, no webhook acknowledgement, and no change to Admin handoff/assignment.
8. For imported conversations, calculate the latest message by timestamp before updating `last_message` and `updated_at`. Preserve existing customer notes, tags, assignment, handoff, and AI settings.
9. Provide bounded batches, request timeouts, rate-limit handling, and a resumable cursor. Do not run an unbounded full-history sync in a single HTTP request.

## Data mapping

- Conversation key: `messenger:<participant-PSID>` (only when the participant can be identified unambiguously).
- Message dedupe key: `messenger:history:<Meta-message-id>` or an equivalent stable unique key.
- Message direction: `incoming` when the sender is the customer; `outgoing` when the sender is the connected Page.
- Message timestamp: Meta's original message timestamp, not import time.
- Message text: empty string is allowed for attachment-only messages; preserve supported attachment metadata without inventing a public media URL.
- Unknown/system events are skipped and counted, not guessed.

## Hard safety gates

- Do not enable import until Meta grants the required access and a read-only preview succeeds against the connected Page.
- Keep the feature owner-only.
- Keep Production untouched until the owner explicitly authorizes a Production change.
- Initial verification must use a separate test database/service. The existing Free staging service has no database, so it cannot validate database writes.
- Never use a customer conversation as a demo recording without masking personal information.
- Do not request or display access tokens, app secrets, raw PSIDs, or private customer content in diagnostic output.

## Current blockers

- Meta App Review for the relevant permissions is not complete.
- Advanced Access for non-role customer conversations is not confirmed.
- `pages_read_engagement` must be present and approved at the access level required by Meta.
- The current Free staging service has no database; a database-backed import test needs a separate authorized test database. Do not repurpose or touch the Production database.
