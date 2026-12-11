"""Outbox: notifications to people and human approvals over chat.

Channels: Slack, Discord, Telegram and a generic webhook. Decisions are read
by polling; no public callback URL and no websocket connection is needed.
See ``docs/channels.md`` for the operator guide.
"""

from .base import Channel, Message, Vote
from .core import Outbox
from .text import neutralize, parse_decision, payload_sha256
from .transport import ChannelError

__all__ = ["Outbox", "Channel", "ChannelError", "Message", "Vote", "neutralize", "parse_decision", "payload_sha256"]
