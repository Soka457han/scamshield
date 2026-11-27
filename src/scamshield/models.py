"""Data passed between the pipeline stages."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, Field

Action = Literal["label_checked", "label_review", "quarantine"]


@dataclass(frozen=True)
class Link:
    url: str
    text: str


@dataclass(frozen=True)
class Email:
    id: str
    sender: str
    sender_domain: str
    subject: str
    body_text: str
    links: tuple[Link, ...] = ()
    sender_flags: tuple[str, ...] = ()  # e.g. malformed From, failed SPF/DMARC


class Verdict(BaseModel):
    """What Claude thinks of one email. Claude has no tools; this is its only output."""

    scam_likelihood: float = Field(ge=0.0, le=1.0)
    claimed_brand: str | None
    reasons: list[str]
    injection_detected: bool
    summary_for_owner: str


@dataclass
class Signals:
    verdict: Verdict | None
    brand_mismatch: bool | None = None
    official_domain: str | None = None
    scam_reports: int | None = None
    page_asks_credentials: bool | None = None
    page_screenshot: bytes | None = None
    sender_flags: tuple[str, ...] = ()
    errors: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Decision:
    action: Action
    alert: bool
    reasons: tuple[str, ...]
