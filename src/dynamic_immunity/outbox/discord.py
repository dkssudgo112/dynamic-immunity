"""Discord channel: REST API v10 over HTTPS, polled. No Gateway connection.

Endpoints used (https://discord.com/developers/docs/resources/message):

- ``POST /channels/{id}/messages`` to post (permission ``SEND_MESSAGES``), with
  ``message_reference`` for follow-ups (needs ``READ_MESSAGE_HISTORY``).
- ``GET /users/@me`` to learn the bot's own user id.
- ``GET /channels/{id}/messages/{id}`` to see which reactions a request has, then
  ``GET .../reactions/{emoji}`` to read who reacted.
- ``GET /channels/{id}/messages?after=`` to read new messages for replies
  (permissions ``VIEW_CHANNEL`` and ``READ_MESSAGE_HISTORY``).

Every message is sent with ``allowed_mentions: {"parse": []}`` so nothing in it
can ping anyone, and with the ``SUPPRESS_EMBEDS`` flag so no link is expanded.
Without the Message Content intent the API returns an empty ``content`` for
other people's messages unless the bot is mentioned in them, so replies only
work with that intent enabled or when the approver mentions the bot.
"""

from __future__ import annotations

import urllib.parse
from typing import Any

from .base import UNTRUSTED_LABEL, Channel, Message, Vote
from .text import QUESTIONS, parse_response
from .transport import ChannelError

APPROVE = "\u2705"   # white heavy check mark
DENY = "\u274c"      # cross mark
_SUPPRESS_EMBEDS = 1 << 2
_PAGE = 100
_MESSAGE_PAGES = 3
_REACTION_PAGES = 5
_PERMANENT = frozenset({400, 404, 405, 413})
_MARKDOWN = "\\*_~|`[]<>#"


def escape_markdown(text: str) -> str:
    """Backslash-escape Discord Markdown so text written by our code is shown literally."""
    return "".join("\\" + ch if ch in _MARKDOWN else ch for ch in text)


def _snowflake(value: Any) -> int:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return 0


class DiscordChannel(Channel):
    kind = "discord"
    approval_capable = True
    default_api_base = "https://discord.com/api/v10"
    default_token_env = "IMMUNITY_DISCORD_TOKEN"
    max_text = 2000
    polls_per_minute = 60
    approve_hint = (f"To decide, react to this message with {APPROVE} (approve) or {DENY} (deny), "
                    "or send in this channel: approve {id}  or  deny {id}")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.target = str(self.settings.get("channel") or "").strip()
        # Discord asks for this exact User-Agent shape: "DiscordBot ($url, $versionNumber)".
        self.user_agent = f"DiscordBot ({self.project_url}, {self.version})"
        self._resume_at = 0.0
        self._buffer: list[tuple[Vote, str]] = []
        self._next_cursor = 0

    def config_problem(self) -> str:
        if not self.target.isdigit():
            return "discord: 'channel' (the numeric channel id) is not set"
        return ""

    def _call(self, method: str, path: str, what: str, *, params: dict[str, Any] | None = None,
              body: Any = None) -> Any:
        wait = self._resume_at - self.clock()
        if wait > 0:
            raise ChannelError("discord: rate limit bucket is empty, waiting for it to reset", retry_after=wait)
        url = self.api_base + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        reply = self.request(method, url, headers={"Authorization": f"Bot {self.token()}"}, body=body)
        # Stay ahead of the limit: when a bucket is used up, wait for its reset instead of collecting a 429.
        if reply.headers.get("x-ratelimit-remaining", "").strip() == "0":
            try:
                reset_after = float(reply.headers.get("x-ratelimit-reset-after", "1"))
            except ValueError:
                reset_after = 1.0
            self._resume_at = self.clock() + min(max(reset_after, 0.0), 3600.0)
        if reply.status >= 400:
            detail = ""
            if isinstance(reply.data, dict):
                detail = " " + str(reply.data.get("message") or "")[:120]
            raise self.error(f"discord {what}: HTTP {reply.status}{detail}", permanent=reply.status in _PERMANENT)
        return reply.data

    def send(self, message: Message) -> dict[str, Any]:
        layout = self.layout(message, measure=lambda text: len(escape_markdown(text)), overhead=24)
        parts = [f"**{escape_markdown(layout.header)}**"]
        if layout.details:
            parts.append(escape_markdown(layout.details))
        if layout.untrusted:
            # Inside a code block Discord renders text literally, and neutralize() left no backtick to close it.
            parts.append(f"{escape_markdown(UNTRUSTED_LABEL)}\n```\n{layout.untrusted}\n```")
        body: dict[str, Any] = {
            "content": "\n".join(parts)[:self.max_text],
            "allowed_mentions": {"parse": []},
            "flags": _SUPPRESS_EMBEDS,
        }
        from .interactions import settings,discord_buttons
        if message.can_approve and settings(self):
            body["components"]=discord_buttons(message.approval_id)
        if message.reply_to and message.reply_to.get("message_id"):
            body["message_reference"] = {"message_id": str(message.reply_to["message_id"]),
                                         "fail_if_not_exists": False}
        data = self._call("POST", f"/channels/{self.target}/messages", "create message", body=body)
        if not isinstance(data, dict) or not data.get("id"):
            raise ChannelError("discord create message: no message id in the response")
        return {"channel_id": str(data.get("channel_id") or self.target), "message_id": str(data["id"])}

    def begin_poll(self, refs: list[dict[str, Any]]) -> None:
        super().begin_poll(refs)
        self._buffer = []
        if not self._self_ids:
            me = self._call("GET", "/users/@me", "get current user")
            if not isinstance(me, dict) or not me.get("id"):
                raise ChannelError("discord get current user: no id in the response")
            self._self_ids = {str(me["id"])}
        # A reply can only come after the request it answers, so reading starts at the oldest waiting request.
        floor = min((_snowflake(ref.get("message_id")) for ref in refs if _snowflake(ref.get("message_id"))), default=0)
        cursor = max(_snowflake(self.state.get("cursor", "0")), floor)
        if not cursor:
            return
        for _ in range(_MESSAGE_PAGES):
            page = self._call("GET", f"/channels/{self.target}/messages", "get channel messages",
                              params={"after": str(cursor), "limit": _PAGE})
            if not isinstance(page, list):
                raise ChannelError("discord get channel messages: unexpected response")
            for item in page:
                if not isinstance(item, dict):
                    continue
                cursor = max(cursor, _snowflake(item.get("id")))
                author = item.get("author") if isinstance(item.get("author"), dict) else {}
                user = str(author.get("id") or "")
                parsed = parse_response(item.get("content"))
                if not parsed or not user:
                    continue
                reference = item.get("message_reference") if isinstance(item.get("message_reference"), dict) else {}
                vote = Vote(parsed[0], user, "reply", named_id=parsed[1], event=str(item.get("id") or ""),
                            bot=user in self._self_ids or bool(author.get("bot") or item.get("webhook_id")),
                            question=parsed[2])
                self._buffer.append((vote, str(reference.get("message_id") or "")))
            if len(page) < _PAGE:
                break
        self._next_cursor = cursor

    def poll(self, approval: dict[str, Any], ref: dict[str, Any]) -> list[Vote]:
        message_id = str(ref.get("message_id") or "")
        channel_id = str(ref.get("channel_id") or self.target)
        votes = [vote for vote, replied_to in self._buffer
                 if (message_id and replied_to == message_id)
                 or (vote.decision in QUESTIONS and replied_to in ref.get("answers",()))
                 or (vote.named_id == approval["id"] and not replied_to)]
        if self._halted or not self._self_ids or not message_id:
            return votes
        try:
            current = self._call("GET", f"/channels/{channel_id}/messages/{message_id}", "get message")
            reactions = current.get("reactions") if isinstance(current, dict) else None
            for reaction in reactions if isinstance(reactions, list) else []:
                emoji = reaction.get("emoji") if isinstance(reaction, dict) else None
                if not isinstance(emoji, dict) or emoji.get("id") or not reaction.get("count"):
                    continue  # a custom emoji that only shares the name does not count
                decision = {APPROVE: "approved", DENY: "denied"}.get(emoji.get("name"), "")
                if decision:
                    self._reactors(channel_id, message_id, str(emoji["name"]), decision, votes)
        except ChannelError as exc:
            exc.votes = votes
            raise
        return votes

    def _reactors(self, channel_id: str, message_id: str, emoji: str, decision: str, votes: list[Vote]) -> None:
        path = f"/channels/{channel_id}/messages/{message_id}/reactions/{urllib.parse.quote(emoji, safe='')}"
        after = ""
        for _ in range(_REACTION_PAGES):
            params: dict[str, Any] = {"limit": _PAGE}
            if after:
                params["after"] = after
            users = self._call("GET", path, "get reactions", params=params)
            if not isinstance(users, list):
                raise ChannelError("discord get reactions: unexpected response")
            for user in users:
                user_id = str(user.get("id") or "") if isinstance(user, dict) else ""
                if user_id:
                    votes.append(Vote(decision, user_id, "reaction", event=f"{message_id}:{emoji}",
                                      bot=user_id in self._self_ids))
                    after = user_id
            if len(users) < _PAGE:
                break

    def end_poll(self) -> None:
        if self._next_cursor and self._next_cursor > _snowflake(self.state.get("cursor", "0")):
            self.state.set("cursor", str(self._next_cursor))
        self._buffer = []
