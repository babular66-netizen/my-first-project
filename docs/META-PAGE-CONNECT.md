# Meta Page Connection — Implementation Notes

## Current baseline

- The app currently reads a single Page token from `PAGE_ACCESS_TOKEN`.
- Messenger send operations use that environment token.
- There is no Facebook Login/OAuth start route, OAuth callback, managed-Page picker, or persisted selected-Page record.
- The More screen currently has no Facebook Page connection entry.
- The Meta App Review request includes `pages_show_list` and `pages_manage_metadata`.

## Required behavior

1. A Main Admin starts Facebook authorization from MRM Inbox.
2. The server creates a cryptographically random, short-lived, single-use OAuth state and validates it on callback.
3. Facebook returns the Pages the authorizing person can manage. The UI shows the Page name and ID, but never exposes Page access tokens to browser JavaScript.
4. Main Admin selects the intended Page. For this deployment the expected Page is **MRM online marketing**; do not silently select a different Page.
5. The server stores the selected Page ID/name and token securely, subscribes the app to the Page's Messenger webhook fields, and verifies the result before reporting Connected.
6. Existing Messenger send code obtains its token from the selected Page connection, with a controlled migration path from the current `PAGE_ACCESS_TOKEN` environment variable.
7. Disconnect/reconnect and token-expiry/error states are visible to Main Admin.

## Security and deployment constraints

- Never put App Secret, user token, or Page token in frontend code, URLs, logs, or chat.
- OAuth callback must validate state, exact redirect URI, and Meta response errors.
- Persist tokens encrypted at rest using a dedicated encryption key from the hosting environment; do not store plaintext tokens in ordinary app settings.
- Require existing Main Admin authentication for start, Page listing/selection, status, and disconnect actions. The OAuth callback itself is the only public route and must be protected by one-time state.
- Do not change the Production Render service, Production environment variables, default branch, or Cloudflare Worker as part of branch development.
- Do not make an automatic deploy. Test on the separate staging service only after the user authorizes staging configuration.

## Meta permission alignment

- `pages_show_list`: list Pages the authorized person manages and allow explicit Page selection.
- `pages_manage_metadata`: subscribe the selected Page to this app's webhook fields.
- `pages_messaging`: send and receive Page Messenger conversations.
- Keep any additional requested permissions only if code and the reviewer walkthrough demonstrate a real use for them.

Meta's Page `/{page-id}/subscribed_apps` documentation specifies both `pages_manage_metadata` and `pages_show_list` for reading/creating Page webhook subscriptions. The Page must also be managed by a person with an eligible Page task.

## Acceptance checks

- OAuth state mismatch, reuse, expiry, and Meta denial are rejected safely.
- Only the selected Page is connected; unrelated Pages are not subscribed.
- The selected Page ID/name is shown in MRM Inbox; tokens are never returned to the browser.
- The Page webhook subscription includes the app's required Messenger fields and is confirmed by a read-after-write check.
- Existing Messenger send path uses the selected Page token and still supports the current configured-token fallback during migration.
- No Production deployment or environment mutation occurs during branch work.
