"""Slack channel: Web API over HTTPS, polled. No Events API, no Socket Mode, no public URL.

Methods used (https://docs.slack.dev/reference/methods):

- ``chat.postMessage`` (scope ``chat:write``) to post, with ``thread_ts`` for follow-ups.
- ``auth.test`` (no scope) to learn the bot's own ``user_id`` and ``bot_id``.
- ``reactions.get`` (scope ``reactions:read``, ``full=true``) to read who reacted.
- ``conversations.replies`` (scope ``channels:history``, or ``groups:history`` for a
  private channel) to read the thread under the request.

``&``, ``<`` and ``>`` are Slack's control characters, so every piece of text
is entity-escaped. ``link_names`` is left out and ``parse`` is ``none``, so
``@here`` typed in text is not turned into a mention and URLs are not linked.
"""

from __future__ import annotations

import urllib.parse
from typing import Any

from .base import UNTRUSTED_LABEL, Channel, Message, Vote
from .text import parse_response
from .transport import ChannelError

# Errors that retrying the same call cannot fix: a message Slack will not take, or one that no longer exists.
_PERMANENT = frozenset({"msg_too_long", "no_text", "invalid_arguments", "invalid_blocks", "too_many_attachments",
                        "message_not_found", "thread_not_found", "bad_timestamp"})
_REPLY_PAGES = 3


def escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class SlackChannel(Channel):
    kind = "slack"
    approval_capable = True
    default_api_base = "https://slack.com/api"
    default_token_env = "IMMUNITY_SLACK_TOKEN"
    max_text = 3900
    polls_per_minute = 40  # reactions.get and conversations.replies are Tier 3 (50+ per minute) for internal apps
    approve_hint = ("To decide, react to this message with :white_check_mark: (approve) or :x: (deny), "
                    "or reply in this thread with: approve {id}  or  deny {id}")
    REACTIONS = {"white_check_mark": "approved", "x": "denied"}

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.target = str(self.settings.get("channel") or "").strip()
        self._reply_cursor: dict[str, str] = {}

    def config_problem(self) -> str:
        if not self.target:
            return "slack: 'channel' (the channel id) is not set"
        return ""

    def secrets(self):
        from .interactions import settings
        import os

        options = settings(self)
        extra = os.environ.get(options["signing_secret_env"], "") if options else ""
        return (*super().secrets(),extra) if extra else super().secrets()

    def _call(self, http_method: str, api_method: str, *, params: dict[str, Any] | None = None,
              body: Any = None) -> dict[str, Any]:
        url = f"{self.api_base}/{api_method}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        reply = self.request(http_method, url, headers={"Authorization": f"Bearer {self.token()}"}, body=body)
        data = reply.data
        if not isinstance(data, dict):
            raise ChannelError(f"slack {api_method}: unexpected response (HTTP {reply.status})")
        if not data.get("ok"):
            code = str(data.get("error") or "unknown_error")[:80]
            if code == "ratelimited":
                raise ChannelError(f"slack {api_method}: rate limited", retry_after=30)
            raise self.error(f"slack {api_method}: {code}", permanent=code in _PERMANENT)
        return data

    def send(self, message: Message) -> dict[str, Any]:
        layout = self.layout(message, measure=lambda text: len(escape(text)), overhead=16)
        # Slack has no escape for a backtick, so trusted text gets a plain quote instead: an unbalanced
        # backtick there must not be able to swallow the fence that opens the untrusted block.
        parts = [f"*{escape(layout.header)}*".replace("`", "'")]
        if layout.details:
            parts.append(escape(layout.details).replace("`", "'"))
        if layout.untrusted:
            parts.append(f"{escape(UNTRUSTED_LABEL)}\n```\n{escape(layout.untrusted)}\n```")
        body: dict[str, Any] = {
            "channel": self.target,
            "text": "\n".join(parts),
            "parse": "none",
            "unfurl_links": False,
            "unfurl_media": False,
        }
        from .interactions import settings,slack_blocks
        if message.can_approve and settings(self):
            body["blocks"]=slack_blocks(body["text"],message.approval_id)
        if message.reply_to and message.reply_to.get("ts"):
            body["thread_ts"] = str(message.reply_to["ts"])
        data = self._call("POST", "chat.postMessage", body=body)
        ts = str(data.get("ts") or "")
        if not ts:
            raise ChannelError("slack chat.postMessage: no message ts in the response")
        return {"channel": str(data.get("channel") or self.target), "ts": ts}

    def begin_poll(self, refs: list[dict[str, Any]]) -> None:
        super().begin_poll(refs)
        if not self._self_ids:
            data = self._call("POST", "auth.test")
            ids = {str(data[key]) for key in ("user_id", "bot_id") if data.get(key)}
            if not ids:
                raise ChannelError("slack auth.test: no bot identity in the response")
            self._self_ids = ids

    def poll(self, approval: dict[str, Any], ref: dict[str, Any]) -> list[Vote]:
        votes: list[Vote] = []
        if self._halted or not self._self_ids:
            return votes
        channel, ts = str(ref.get("channel") or ""), str(ref.get("ts") or "")
        if not channel or not ts:
            return votes
        try:
            self._reaction_votes(channel, ts, votes)
            self._reply_votes(channel, ts, votes)
        except ChannelError as exc:
            exc.votes = votes
            raise
        return votes

    def _reaction_votes(self, channel: str, ts: str, votes: list[Vote]) -> None:
        data = self._call("GET", "reactions.get", params={"channel": channel, "timestamp": ts, "full": "true"})
        message = data.get("message") if isinstance(data.get("message"), dict) else {}
        for reaction in message.get("reactions") or []:
            if not isinstance(reaction, dict):
                continue
            name = str(reaction.get("name") or "").split("::")[0]
            decision = self.REACTIONS.get(name)
            if not decision:
                continue
            for user in reaction.get("users") or []:
                user = str(user)
                votes.append(Vote(decision, user, "reaction", event=f"{ts}:{name}", bot=user in self._self_ids))

    def _reply_votes(self, channel: str, ts: str, votes: list[Vote]) -> None:
        params: dict[str, Any] = {"channel": channel, "ts": ts, "limit": 100}
        oldest = self._reply_cursor.get(ts)
        if oldest:
            params["oldest"] = oldest
        newest = oldest or ""
        for _ in range(_REPLY_PAGES):
            data = self._call("GET", "conversations.replies", params=params)
            for item in data.get("messages") or []:
                if not isinstance(item, dict):
                    continue
                item_ts = str(item.get("ts") or "")
                if not item_ts or item_ts == ts:
                    continue  # the request message itself
                if _ts_key(item_ts) > _ts_key(newest):
                    newest = item_ts
                parsed = parse_response(item.get("text"))
                user = str(item.get("user") or item.get("bot_id") or "")
                if not parsed or not user:
                    continue
                own = user in self._self_ids or str(item.get("bot_id") or "") in self._self_ids
                votes.append(Vote(parsed[0], user, "reply", named_id=parsed[1], event=item_ts,
                                  bot=own or bool(item.get("bot_id")),question=parsed[2]))
            metadata = data.get("response_metadata") if isinstance(data.get("response_metadata"), dict) else {}
            cursor = metadata.get("next_cursor") if data.get("has_more") else ""
            if not cursor:
                break
            params["cursor"] = cursor
        if newest:
            self._reply_cursor[ts] = newest


def _ts_key(ts: str) -> tuple[int, int]:
    whole, _, fraction = ts.partition(".")
    try:
        return int(whole or 0), int(fraction or 0)
    except ValueError:
        return 0, 0
