"""Telegram channel: Bot API over HTTPS, read with ``getUpdates``. No webhook.

Methods used (https://core.telegram.org/bots/api):

- ``sendMessage`` with explicit ``entities`` and no ``parse_mode``, so no part of
  the text is parsed as Markdown or HTML. The untrusted quote is one ``pre``
  entity. Requests carry an inline keyboard with an Approve and a Deny button.
- ``getUpdates`` with ``offset`` and ``allowed_updates`` of ``message``,
  ``callback_query`` and ``message_reaction``.
- ``answerCallbackQuery`` so the client stops showing a progress bar.
- ``getMe`` to learn the bot's own user id.

The token is part of the URL path, so no URL from this module is ever put in
an error. Telegram's reaction set has no check mark or cross, so the reactions
that count here are thumbs up and thumbs down, and Telegram only reports
reactions to a bot that is an administrator of the chat.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from .base import UNTRUSTED_LABEL, Channel, Message, Vote
from .text import ID_PATTERN, QUESTIONS, parse_response, utf16_len
from .transport import ChannelError

APPROVE_REACTION = "\U0001F44D"   # thumbs up
DENY_REACTION = "\U0001F44E"      # thumbs down
ALLOWED_UPDATES = ["message", "callback_query", "message_reaction"]
_BUTTON = re.compile(r"^di:(approve|deny|info|analyze|research):(" + ID_PATTERN + r")$")
_BATCH = 100
_BATCHES = 5
_PERMANENT = frozenset({400, 403})


class TelegramChannel(Channel):
    kind = "telegram"
    approval_capable = True
    default_api_base = "https://api.telegram.org"
    default_token_env = "IMMUNITY_TELEGRAM_TOKEN"
    max_text = 4096
    polls_per_minute = 600  # one getUpdates call serves every waiting request
    approve_hint = ("To decide, press a button under this message, or reply to this message with: "
                    "approve {id}  or  deny {id}")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.target = str(self.settings.get("chat") or "").strip()
        try:
            self.long_poll = min(max(int(self.settings.get("long_poll_seconds", 0)), 0), 50)
        except (TypeError, ValueError):
            self.long_poll = 0
        self._buffer: list[tuple[Vote, str, str]] = []   # vote, chat id, message id it is attached to
        self._next_offset: int | None = None

    def config_problem(self) -> str:
        if not self.target:
            return "telegram: 'chat' (the chat id) is not set"
        return ""

    def _call(self, method: str, body: dict[str, Any] | None = None, *, timeout: float | None = None) -> Any:
        url = f"{self.api_base}/bot{urllib.parse.quote(self.token(), safe=':')}/{method}"
        reply = self.request("POST", url, body=body or {}, timeout=timeout)
        data = reply.data
        if not isinstance(data, dict):
            raise ChannelError(f"telegram {method}: unexpected response (HTTP {reply.status})")
        if not data.get("ok"):
            code = data.get("error_code") if isinstance(data.get("error_code"), int) else reply.status
            parameters = data.get("parameters") if isinstance(data.get("parameters"), dict) else {}
            wait = parameters.get("retry_after")
            raise self.error(f"telegram {method}: {code} {str(data.get('description') or '')[:200]}",
                             retry_after=float(wait) if isinstance(wait, (int, float)) else 0.0,
                             permanent=code in _PERMANENT)
        return data.get("result")

    def send(self, message: Message) -> dict[str, Any]:
        layout = self.layout(message, measure=utf16_len, overhead=8)
        text = layout.header
        entities: list[dict[str, Any]] = [{"type": "bold", "offset": 0, "length": utf16_len(layout.header)}]
        if layout.details:
            text += "\n" + layout.details
        if layout.untrusted:
            text += "\n" + UNTRUSTED_LABEL + "\n"
            entities.append({"type": "pre", "offset": utf16_len(text), "length": utf16_len(layout.untrusted)})
            text += layout.untrusted
        body: dict[str, Any] = {
            "chat_id": int(self.target) if self.target.lstrip("-").isdigit() else self.target,
            "text": text,
            "entities": entities,
            "link_preview_options": {"is_disabled": True},
        }
        if message.role == "request" and message.can_approve:
            body["reply_markup"] = {
                "inline_keyboard": [
                    [
                        {"text": "Approve", "callback_data": f"di:approve:{message.approval_id}"},
                        {"text": "Deny", "callback_data": f"di:deny:{message.approval_id}"},
                    ],
                    [
                        {"text": label, "callback_data": f"di:{action}:{message.approval_id}"}
                        for action, label in (
                            ("info", "상세 정보"),
                            ("analyze", "추가 분석"),
                            ("research", "추가 연구"),
                        )
                    ],
                ]
            }
        if message.reply_to and message.reply_to.get("message_id"):
            body["reply_parameters"] = {"message_id": int(message.reply_to["message_id"]),
                                        "allow_sending_without_reply": True}
        result = self._call("sendMessage", body)
        if not isinstance(result, dict) or "message_id" not in result:
            raise ChannelError("telegram sendMessage: no message id in the response")
        chat = result.get("chat") if isinstance(result.get("chat"), dict) else {}
        return {"chat_id": str(chat.get("id", self.target)), "message_id": int(result["message_id"])}

    def begin_poll(self, refs: list[dict[str, Any]]) -> None:
        super().begin_poll(refs)
        self._buffer = []
        self._next_offset = None
        if not self._self_ids:
            me = self._call("getMe")
            if not isinstance(me, dict) or "id" not in me:
                raise ChannelError("telegram getMe: no id in the response")
            self._self_ids = {str(me["id"])}
        offset = self.state.get("offset")
        answered: list[str] = []
        for _ in range(_BATCHES):
            body: dict[str, Any] = {"limit": _BATCH, "timeout": self.long_poll, "allowed_updates": ALLOWED_UPDATES}
            if isinstance(offset, int):
                body["offset"] = offset
            updates = self._call("getUpdates", body, timeout=self.timeout + self.long_poll)
            if not isinstance(updates, list):
                raise ChannelError("telegram getUpdates: unexpected response")
            for update in updates:
                if not isinstance(update, dict) or not isinstance(update.get("update_id"), int):
                    continue
                offset = max(offset if isinstance(offset, int) else 0, update["update_id"] + 1)
                self._read(update, answered)
            if len(updates) < _BATCH:
                break
        self._next_offset = offset if isinstance(offset, int) else None
        for query_id in answered:
            try:
                self._call("answerCallbackQuery", {"callback_query_id": query_id,
                                                   "text": "Recorded. Only configured approvers count."})
            except ChannelError:
                pass  # cosmetic: the button press is already read

    def _read(self, update: dict[str, Any], answered: list[str]) -> None:
        event = str(update["update_id"])
        query = update.get("callback_query")
        if isinstance(query, dict):
            if query.get("id"):
                answered.append(str(query["id"]))
            sender = query.get("from") if isinstance(query.get("from"), dict) else {}
            origin = query.get("message") if isinstance(query.get("message"), dict) else {}
            chat = origin.get("chat") if isinstance(origin.get("chat"), dict) else {}
            match = _BUTTON.match(str(query.get("data") or ""))
            if match and "id" in sender and "message_id" in origin and "id" in chat:
                action={"approve":"approved","deny":"denied"}.get(match.group(1),match.group(1))
                vote = Vote(action, str(sender["id"]), "button", named_id=match.group(2), event=event,
                            bot=bool(sender.get("is_bot")) or str(sender["id"]) in self._self_ids)
                self._buffer.append((vote, str(chat["id"]), str(origin["message_id"])))
            return
        message = update.get("message")
        if isinstance(message, dict):
            sender = message.get("from") if isinstance(message.get("from"), dict) else {}
            chat = message.get("chat") if isinstance(message.get("chat"), dict) else {}
            parsed = parse_response(message.get("text"))
            if parsed and "id" in sender and "id" in chat:
                replied = message.get("reply_to_message") if isinstance(message.get("reply_to_message"), dict) else {}
                vote = Vote(parsed[0], str(sender["id"]), "reply", named_id=parsed[1], event=event,
                            bot=bool(sender.get("is_bot")) or str(sender["id"]) in self._self_ids,question=parsed[2])
                self._buffer.append((vote, str(chat["id"]), str(replied.get("message_id", ""))))
            return
        reaction = update.get("message_reaction")
        if isinstance(reaction, dict):
            sender = reaction.get("user") if isinstance(reaction.get("user"), dict) else {}
            chat = reaction.get("chat") if isinstance(reaction.get("chat"), dict) else {}
            if "id" not in sender or "id" not in chat or "message_id" not in reaction:
                return  # anonymous reactions carry no user and cannot count
            for item in reaction.get("new_reaction") or []:
                emoji = item.get("emoji") if isinstance(item, dict) and item.get("type") == "emoji" else ""
                decision = "approved" if emoji == APPROVE_REACTION else "denied" if emoji == DENY_REACTION else ""
                if decision:
                    vote = Vote(decision, str(sender["id"]), "reaction", event=event,
                                bot=str(sender["id"]) in self._self_ids)
                    self._buffer.append((vote, str(chat["id"]), str(reaction["message_id"])))

    def poll(self, approval: dict[str, Any], ref: dict[str, Any]) -> list[Vote]:
        chat_id, message_id = str(ref.get("chat_id") or ""), str(ref.get("message_id") or "")
        if not chat_id or not message_id:
            return []
        # Only the chat the request was posted in counts: anyone can open a private chat with a bot.
        return [vote for vote, chat, attached in self._buffer
                if chat == chat_id and (attached==message_id
                     or (vote.decision in QUESTIONS and vote.via=="reply" and attached in ref.get("answers",()))
                     or (vote.named_id==approval["id"] and not attached and vote.via=="reply"))]

    def end_poll(self) -> None:
        if self._next_offset is not None:
            self.state.set("offset", self._next_offset)
        self._buffer = []
        self._next_offset = None
