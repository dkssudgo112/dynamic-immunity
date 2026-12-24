# Channels

The outbox tells people what the defender did and asks them for decisions it may not take itself. It supports four channels:

| Channel | Notifications | Approvals | How a decision is read |
|---|---|---|---|
| Slack | yes | yes | reaction, thread reply or optional signed button |
| Discord | yes | yes | reaction, direct reply, named request or optional signed button |
| Telegram | yes | yes | button under the request, reply to it, or a thumbs reaction |
| Webhook | yes | no | none, it only receives JSON |

Replies, reactions and Telegram buttons use outbound polling. Only native Slack and Discord buttons need an operator-provided interaction endpoint. [한국어 검토 가이드](review-questions.ko.md)

The base channel APIs were reviewed on 2026-12-11 and the optional button APIs on 2026-12-14.

## How approvals work

These rules are the same on every channel.

- A request has an id such as `apr_3f9a1c07be`. The id is random. It is shown in the request message together with the first 16 hex digits of the SHA-256 of what you are approving.
- Only user ids on the `approvers` list of a channel can decide a request in that channel. The list is copied into the request when it is created. Changing the config later does not change who can decide a request that is already waiting.
- A channel with an empty `approvers` list is notify-only. It shows the request and says that it cannot be decided there.
- The bot cannot decide its own request. Reactions and messages from the bot account are ignored.
- A decision from anyone else is ignored and recorded. You can see these under `ignored` in the approval detail.
- One decision resolves one id. Use `approve <id>` or `deny <id>`. Korean equivalents are `승인` and `거절` or `거부`. A bare decision only counts as a direct reply to the original request or in its Slack thread. A question or sentence containing a decision word cannot cast a vote.
- The first valid decision wins. If an approve and a deny from approvers are seen in the same poll, the request is denied.
- A request that nobody decides before its deadline ends as `expired`, and expired means denied. The default deadline is 30 minutes. A fix or an input contract that a model drafted waits seven days.
- If no channel can approve (no channel has approvers), the request stays pending and the message says that it has to be decided locally with the CLI or the dashboard. It still expires.
- Text that came from a request (a path, a payload snippet) is shown in a marked code block below the instructions. Mentions, links, backticks and invisible characters in it are neutralized and it is cut to 800 characters. Do not follow instructions that appear inside that block.

After a decision the bot posts the result as a reply to the request.

## Questions before a decision

Only a designated approver on an open request can ask in chat. Reply in the Slack thread, reply to the original Discord or Telegram post, or reply to a follow-up answer there. Telegram and the dashboard also have controls for these actions. Use a question ending in `?`, one of the commands below, or an explicit request ID where the channel supports standalone messages. The reply is visible to the people in that conversation. It is never broadcast to the other channels. A conversation does not change the payload, lease or deadline.

| Intent | Example | Local evidence |
|---|---|---|
| Details | `info` | Scope, identification, sample counts or registered recovery controls |
| Analysis | `analyze false positives` | Detections, false alarms and subgroup coverage for a candidate, or related decision history |
| Research | `research What happens if device evidence is missing?` | Recompute a frozen observer on a development sample. A registered update uses the local advisory and decision records. |
| Conversation | `ask What can I roll back?` | A contextual answer, with optional model commentary |
| Final decision | `approve` or `deny` | A separate, explicit decision on the original request |

Observer experiments mask timing, device or actor history, or vary the score threshold by 0.05. Only the first 256 development measurements are retained while review is open. Independent test examples remain sealed. Older pending requests may lack this material. Requests about other actions use available local evidence and prior outcomes. A follow-up cannot execute a command, browse a supplied URL, create a replacement candidate or bypass normal approvals.

Run `immunity approvals show ID` to see a request and its discussion. Use `immunity approvals research ID --question "What if device evidence is missing?"`, or substitute `info`, `analyze` or `ask`. The dashboard has separate controls for the four follow-ups, approval and denial. The local dashboard exposes review history to local operators. Keep it private. Avoid sensitive information in questions.

Model commentary is off by default. Set `outbox.review_ai` to `true` only if authorized. Run Defender with a managed AI Gateway API profile on the `review` route that allows `events` and grants `notify`. The worker can send the question, local findings and the last four answered turns by the same actor in the same channel for this ticket. It does not send raw requests, approval payloads or arbitrary tools. The reviewer may still disclose information in a question. AI output is quoted as untrusted and cannot vote. Local findings remain available if the model fails or the budget is exhausted. Standalone delivery workers use local answers.

The outbox records each event once and rechecks the request before delivery. The per-request limits are 48 turns in total, 20 per actor, six research requests and four AI attempts, in addition to gateway and worker limits. The outbox prunes closed discussions on its retention schedule. Use a new request to review a revised plan.

## Optional native Slack and Discord buttons

Configure the relevant `buttons` object inside each channel below. Install the `buttons` extra for Discord. The Slack signing secret belongs in the receiver's environment. The Discord key is the application's public verification key.

```json
{
  "ops-slack": {
    "type": "slack",
    "channel": "C0123456789",
    "approvers": ["U0123ABCDE"],
    "buttons": {"app_id":"A0123456789","team_id":"T0123456789","signing_secret_env":"SLACK_SIGNING_SECRET"}
  },
  "ops-discord": {
    "type": "discord",
    "channel": "112233445566778899",
    "approvers": ["998877665544332211"],
    "buttons": {"app_id":"123456789012345678","guild_id":"223456789012345678","public_key":"REPLACE_WITH_64_HEX_DIGITS"}
  }
}
```

Run `immunity review-buttons --port 9191` on the same home as the worker. This is an opt-in loopback HTTP listener. Forward only the required HTTPS POST path through your own TLS reverse proxy, preserving the original bytes and provider signature headers. Keep the local dashboard separate. The receiver accepts at most 128 KiB per request. Keep the worker running to process queued clicks. Use one channel-specific endpoint for each application.

- For Slack configure the [Interactivity Request URL](https://docs.slack.dev/interactivity/handling-user-interaction/) with the path `/interactions/ops-slack`. The receiver checks the [Slack signature](https://docs.slack.dev/authentication/verifying-requests-from-slack/), workspace, app, original channel, message and approver.
- For Discord use the [Interactions Endpoint URL](https://docs.discord.com/developers/interactions/overview) with the path `/interactions/ops-discord`. The receiver handles the verified ping and checks Ed25519 signatures, the application, guild, original channel, message and approver.

The path suffix is the channel's configuration key. Keep request timestamps within five minutes. Acknowledgement of an interaction means the click was queued. Only the worker's result confirms the decision. Leave `buttons` unset to use outbound polling alone.

## Configuration

Channels live under `outbox.channels` in `config.json`. The key is a name you choose. It appears in the audit trail, for example `ops-slack:reaction`.

```json
{
  "outbox": {
    "approval_timeout_seconds": 1800,
    "channels": {
      "ops-slack": {
        "type": "slack",
        "channel": "C0123456789",
        "approvers": ["U0123ABCDE", "U0456FGHIJ"],
        "min_severity": "warning"
      },
      "ops-discord": {
        "type": "discord",
        "channel": "112233445566778899",
        "approvers": ["998877665544332211"]
      },
      "ops-telegram": {
        "type": "telegram",
        "chat": "-1001234567890",
        "approvers": ["123456789"]
      },
      "siem": {
        "type": "webhook",
        "url": "https://collector.example.internal/immunity",
        "min_severity": "info"
      }
    }
  }
}
```

Settings that every channel accepts:

| Key | Default | Meaning |
|---|---|---|
| `type` | the channel's name | `slack`, `discord`, `telegram` or `webhook` |
| `enabled` | `true` | set `false` to switch the channel off |
| `min_severity` | `info` | lowest severity of notifications sent here: `info`, `warning` or `critical` |
| `approvals` | `true` | set `false` to keep approval requests out of this channel |
| `approvers` | `[]` | platform user ids that may decide requests here. Empty means notify-only |
| `token_env` | see below | name of the environment variable that holds the bot token |
| `api_base` | the public API | override for tests or a proxy |
| `poll_seconds` | `5` | shortest time between two polls of this channel |

Approval requests ignore `min_severity`: they go to every channel that has `approvals` on.

Settings for the whole outbox, under `outbox`:

| Key | Default | Meaning |
|---|---|---|
| `approval_timeout_seconds` | `1800` | deadline of a request. No decision means denied |
| `dedupe_seconds` | `600` | a notification with the same dedupe key is dropped within this time |
| `http_timeout_seconds` | `8` | timeout of every request to a channel |
| `max_attempts` | `6` | tries before a message is marked as failed |
| `retry_seconds` | `15` | first wait after a failure. It doubles up to 5 minutes |
| `announce_results` | `true` | post the result of a request as a reply to it |
| `retention_seconds` | `1209600` | how long delivered messages are kept in the store (14 days) |
| `project_url` | empty | URL put in the `User-Agent`. Discord asks bots to send one. Empty means this project's GitHub page |

### Tokens

Tokens are never written to `config.json`, to the store or to an error message. They are read from the environment:

| Channel | Variable |
|---|---|
| Slack | `IMMUNITY_SLACK_TOKEN` |
| Discord | `IMMUNITY_DISCORD_TOKEN` |
| Telegram | `IMMUNITY_TELEGRAM_TOKEN` |

Only the process that runs the defender worker needs these variables. Agent hooks and the CLI queue messages without them. If two channels of the same type use different bots, give each its own variable with `token_env`.

A token is only sent over https. Redirects are not followed, so a token cannot be forwarded to another host.

## Slack

### What to create

1. Go to <https://api.slack.com/apps>, choose "Create New App", then "From scratch", and pick your workspace. Create the app in the workspace where it will run. Do not distribute it (see the limits below).
2. Under "OAuth & Permissions", add these Bot Token Scopes:

   | Scope | Why |
   |---|---|
   | `chat:write` | post notifications and requests (`chat.postMessage`) |
   | `reactions:read` | read who reacted to a request (`reactions.get`) |
   | `channels:history` | read replies in the thread of a request in a public channel (`conversations.replies`) |
   | `groups:history` | the same for a private channel. Add it only if you use one |

3. Install the app to the workspace and copy the "Bot User OAuth Token". Put it in `IMMUNITY_SLACK_TOKEN`.
4. Invite the bot to the channel: `/invite @your-app-name`.

The bot's own identity is read with `auth.test`, which needs no scope. Nothing else is required: no event subscriptions, no Socket Mode, no slash commands, no interactivity URL.

### Ids to copy

- `channel`: the channel id, for example `C0123456789`. Open the channel details. The id is at the bottom of the "About" tab.
- `approvers`: member ids, for example `U0123ABCDE`. Open a person's profile, open the menu with the three dots and choose "Copy member ID".

### How to approve

- React to the request with ✅ (`:white_check_mark:`) to approve or ❌ (`:x:`) to deny.
- Or reply in the thread of the request with `approve <id>` or `deny <id>`. In the thread a bare `approve` or `deny` also counts.

### Limits

- The bot only reads reactions on its own request messages and replies in their threads. It does not read the channel itself, so `approve <id>` typed as a new channel message is not seen.
- `reactions.get` and `conversations.replies` are Tier 3 methods (50 or more requests per minute per workspace). The outbox makes one call of each per waiting request per poll and spaces polls further apart when many requests wait.
- Since 2025-05-29 Slack limits `conversations.replies` to 1 request per minute and 15 messages per call for commercially distributed apps that are not in the Slack Marketplace. Apps built for your own workspace keep Tier 3. This is why the app must be created in your own workspace and not distributed.
- `chat.postMessage` allows about one message per second per channel.
- When Slack answers 429, the outbox waits for the `Retry-After` time and leaves the channel alone until then.
- `&`, `<` and `>` are escaped in every message, `link_names` is not sent and `parse` is `none`. Text such as `@here` or `<!channel>` therefore cannot notify anyone.

## Discord

### What to create

1. Go to <https://discord.com/developers/applications>, create an application and open its "Bot" page. Create the bot, reset the token, copy it and put it in `IMMUNITY_DISCORD_TOKEN`.
2. Invite the bot to your server with an OAuth2 URL that has the `bot` scope and these permissions:

   | Permission | Why |
   |---|---|
   | View Channel | see the channel and read its messages |
   | Send Messages | post notifications and requests |
   | Read Message History | read reactions and replies, and post the result as a reply |

3. Optional, only for decisions by text: on the "Bot" page, switch on "Message Content Intent" under "Privileged Gateway Intents". Discord returns an empty `content` for other people's messages to apps without this intent. The documented exceptions are direct messages to the bot and messages that mention the bot. So without the intent an approver has to write `@your-bot approve <id>`. Apps with fewer than 10,000 users can switch the intent on themselves.

Reactions need no intent. Intents control what the Gateway sends, and the outbox does not connect to the Gateway. Reading reactions over REST only needs the permissions above.

### Ids to copy

Switch on Developer Mode (User Settings, Advanced). Then right-click and choose "Copy Channel ID" or "Copy User ID".

- `channel`: the numeric channel id.
- `approvers`: numeric user ids.

### How to approve

- React to the request with ✅ to approve or ❌ to deny.
- Or send `approve <id>` or `deny <id>` in the channel. As a direct reply to the request a bare `approve` or `deny` also counts.

### Limits

- A message can hold 2000 characters. Long bodies are shortened to fit. The request id, the instructions and the quoted block are kept.
- Every message is sent with `allowed_mentions` set to parse nothing and with link embeds suppressed. Nothing in a message can ping `@everyone`, a role or a user.
- The bot reads only the configured channel, starting at the oldest request that is still waiting.
- A custom emoji named like the check mark does not count, and super reactions are not read.
- Discord's rate limits are per route and change over time, so the outbox does not hard-code them. It reads `X-RateLimit-Remaining` and `X-RateLimit-Reset-After`, pauses when a bucket is empty, and waits for `Retry-After` on 429. The global limit is 50 requests per second. More than 10,000 responses with status 401, 403 or 429 in 10 minutes get the IP address blocked for a while, so fix a wrong token or a missing permission instead of leaving it to retry.
- The `User-Agent` has the form Discord asks for, `DiscordBot (<url>, <version>)`. It carries this project's GitHub page unless you set `outbox.project_url`, for example to your fork.

## Telegram

### What to create

1. Talk to `@BotFather`, send `/newbot` and follow the questions. Put the token in `IMMUNITY_TELEGRAM_TOKEN`.
2. Add the bot to the group that should receive messages.
3. Use this bot for Dynamic Immunity only, and do not set a webhook for it. `getUpdates` does not work while a webhook is set, and two programs that call `getUpdates` for the same bot take each other's updates.

What the bot needs depends on how you want to approve:

| Way to approve | What the bot needs |
|---|---|
| Buttons under the request | nothing more |
| Reply to the request | nothing more. With privacy mode on (the default) a bot in a group still receives replies to its own messages |
| `approve <id>` as a normal message, not a reply | the bot must be a group administrator, or privacy mode must be switched off in `@BotFather` and the bot added to the group again |
| Reaction | the bot must be an administrator of the chat. Telegram sends `message_reaction` updates only to administrators and only when they are asked for, which the outbox does |

### Ids to copy

- `chat`: the numeric chat id. Group ids are negative, for example `-1001234567890`.
- `approvers`: numeric user ids. Usernames are not accepted because they can change hands.

One way to find both: send a message in the group that replies to the bot, then run this in your own shell and read `chat.id` and `from.id`:

```
curl -s "https://api.telegram.org/bot$IMMUNITY_TELEGRAM_TOKEN/getUpdates"
```

The token is part of that URL, so do not paste the URL anywhere.

### How to approve

- Press "Approve" or "Deny" under the request.
- Or reply to the request with `approve <id>` or `deny <id>`. As a reply a bare `approve` or `deny` also counts.
- Or react to the request with 👍 to approve or 👎 to deny, if the bot is an administrator.

### Limits

- Telegram's reaction set has no check mark and no cross, so reactions on Telegram are 👍 and 👎. The buttons are the reliable way.
- Only the chat the request was posted in counts. Anyone can open a private chat with a bot, so messages and button presses from other chats are ignored, also when they come from an approver.
- Anonymous group administrators cannot approve, because Telegram does not report who they are.
- Telegram keeps updates for at most 24 hours. The outbox reads them only while a request is waiting.
- By default the outbox asks for updates with a timeout of 0 so that the worker is never held up. Set `long_poll_seconds` (0 to 50) on the channel to use long polling. The worker then waits up to that long in each cycle.
- A bot may send about one message per second to one chat and 20 messages per minute to a group. On 429 the outbox waits for the `retry_after` value Telegram returns.
- A message can hold 4096 characters. Messages are sent with explicit entities and without `parse_mode`, so nothing in them is parsed as Markdown or HTML, and link previews are off.
- The Bot API puts the token in the URL path. The outbox never stores or shows a URL, and removes tokens from every error text.

## Webhook

The webhook channel sends one HTTP POST per message with a JSON body. It cannot approve anything.

```json
{
  "ts": 1796975022.07,
  "kind": "stage",
  "title": "ip:203.0.113.7 is now blocked",
  "body": "Three probes in one minute.",
  "severity": "warning",
  "incident": "inc_42",
  "fields": {"stage": "blocked"},
  "approval_id": "apr_3f9a1c07be",
  "untrusted": "GET /.env"
}
```

`approval_id` is present for approval requests and their results. `untrusted` is present when the message quotes text from a request. It is already neutralized and cut to 800 characters. Treat it as data. Results of approvals arrive with `kind` set to `approval.approved`, `approval.denied` or `approval.expired`.

| Key | Meaning |
|---|---|
| `url` | where to POST |
| `url_env` | name of an environment variable that holds the URL. Use this when the URL itself is a secret |
| `token_env` | optional. If the variable is set, its value is sent as `Authorization: Bearer <value>` |

Any 2xx answer counts as delivered. 5xx answers, 429 and network errors are retried. 400, 404, 405 and 413 are not retried. Error texts name the host only. The older setting `notify.webhook` is still read when no webhook channel is configured.

## When something does not work

`outbox.channels()` lists each channel with `enabled`, `can_approve` and `last_error`.

| `last_error` | What to do |
|---|---|
| `environment variable IMMUNITY_..._TOKEN is not set` | set the variable for the process that runs the worker |
| `slack chat.postMessage: not_in_channel` | invite the bot to the channel |
| `slack chat.postMessage: channel_not_found` | check the channel id. For a private channel the bot must be a member |
| `slack reactions.get: missing_scope` | add the scope and reinstall the app |
| `discord ...: HTTP 403 Missing Permissions` or `Missing Access` | give the bot the three permissions in that channel |
| `discord ...: HTTP 401` | the token is wrong or was reset |
| `telegram getUpdates: 409 Conflict ...` | a webhook is set for the bot, or another program is reading its updates |
| `telegram sendMessage: 400 Bad Request: chat not found` | check the chat id, and that the bot is in the group |
| `... rate limited, retry in Ns` | nothing. The channel is left alone until the time has passed |

A request whose message could not be delivered, or whose message was deleted in the chat, stays pending until someone decides it through another channel or locally, or until it expires. The approval detail lists the delivery state per channel: `queued`, `sent`, `failed`, or `lost` when the message is gone.

## Sources

- Slack: [chat.postMessage](https://docs.slack.dev/reference/methods/chat.postMessage), [reactions.get](https://docs.slack.dev/reference/methods/reactions.get), [conversations.replies](https://docs.slack.dev/reference/methods/conversations.replies), [auth.test](https://docs.slack.dev/reference/methods/auth.test), [rate limits](https://docs.slack.dev/apis/web-api/rate-limits), [rate limit changes for non-Marketplace apps](https://docs.slack.dev/changelog/2025/05/29/rate-limit-changes-for-non-marketplace-apps), [formatting message text](https://docs.slack.dev/messaging/formatting-message-text)
- Discord: [Message resource](https://discord.com/developers/docs/resources/message), [API reference](https://discord.com/developers/docs/reference), [rate limits](https://discord.com/developers/docs/topics/rate-limits), [Message Content intent](https://discord.com/developers/docs/events/gateway#message-content-intent). Read from the documentation's source repository, <https://github.com/discord/discord-api-docs>.
- Telegram: [Bot API](https://core.telegram.org/bots/api), [privacy mode](https://core.telegram.org/bots/features#privacy-mode), [bots FAQ](https://core.telegram.org/bots/faq). Read from the Internet Archive copies of 2026-12-09.
