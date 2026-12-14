"""Outbox: notifications to people and human approvals over chat.

Slack, Discord and Telegram support follow-up questions and decisions by polling.
Optional signed endpoints handle native Slack and Discord buttons. Webhooks only notify.
See ``docs/channels.md`` for the operator guide.
"""

from .base import Channel, Message, Vote
from .core import Outbox
from .text import neutralize, parse_decision, payload_sha256
from .transport import ChannelError

__all__ = ["Outbox", "Channel", "ChannelError", "Message", "Vote", "neutralize", "parse_decision", "payload_sha256"]
