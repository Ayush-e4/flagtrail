"""Email over SMTP: a plain-text body with an HTML alternative.

TLS is STARTTLS on 587 by default, implicit TLS with ``ssl`` (465), or ``none``
only when asked (a local relay or Mailpit). The subject is one line: a flag name
with a newline in it can't add headers.
"""

from __future__ import annotations

import html
import smtplib
import ssl
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any

from ..sanitize import oneline, term
from .channels import Channel, DeliveryError
from .message import Message


@dataclass
class Email(Channel):
    host: str = ""
    port: int = 587
    sender: str = ""
    to: list[str] = field(default_factory=list)
    user: str | None = None
    password: str | None = field(default=None, repr=False)
    tls: str = "starttls"  # starttls | ssl | none

    def render(self, msg: Message) -> EmailMessage:
        mail = EmailMessage()
        mail["Subject"] = oneline(f"[flagtrail] {msg.severity.upper()}: {msg.title}", 200)
        mail["From"] = self.sender
        mail["To"] = ", ".join(self.to)
        facts = [(k, v) for k, v in (("Environment", msg.environment), ("Made by", msg.actor),
                                     ("Alert", msg.code), ("Severity", msg.severity)) if v]
        text = [f"{msg.icon} {term(msg.title, 300)}", ""]
        text += [f"{k}: {term(v, 200)}" for k, v in facts]
        body = [f"  - {term(c, 300)}" for c in msg.changes] or (
            [term(msg.detail, 3000)] if msg.detail else [])
        text += ["", *body] if body else []
        if msg.more:
            text.append(f"  …and {msg.more} more")
        if msg.seq is not None:
            text += ["", f"Recorded in flagtrail's signed log as entry #{msg.seq}. "
                     f"Check it: {msg.proof}"]
        if msg.link:
            text.append(f"Open in flagtrail: {msg.link}")
        mail.set_content("\n".join(text) + "\n")
        mail.add_alternative(self._html(msg, facts), subtype="html")
        return mail

    def _html(self, msg: Message, facts: list[tuple[str, Any]]) -> str:
        def e(v: Any, limit: int = 300) -> str:
            return html.escape(term(v, limit))

        color = {"critical": "#b42318", "warning": "#b54708"}.get(msg.severity, "#067647")
        rows = "".join(f"<tr><td style='color:#667085;padding:2px 12px 2px 0'>{k}</td>"
                       f"<td>{e(v, 200)}</td></tr>" for k, v in facts)
        items = "".join(f"<li><code>{e(c)}</code></li>" for c in msg.changes)
        more = f"<li>…and {msg.more} more</li>" if msg.more else ""
        body = f"<ul>{items}{more}</ul>" if items else (f"<p>{e(msg.detail, 3000)}</p>"
                                                       if msg.detail else "")
        proof = (f"<p style='color:#667085'>Recorded in flagtrail's signed log as entry "
                 f"#{msg.seq}. Check it: <code>{e(msg.proof)}</code></p>"
                 if msg.seq is not None else "")
        button = (f"<p><a href='{html.escape(msg.link)}'>Open in flagtrail</a></p>"
                  if msg.link else "")
        return (f"<div style='font-family:system-ui,sans-serif;max-width:640px'>"
                f"<h2 style='color:{color}'>{msg.icon} {e(msg.title)}</h2>"
                f"<table>{rows}</table>{body}{proof}{button}</div>")

    def deliver(self, msg: Message, timeout: float) -> None:
        mail = self.render(msg)
        try:
            if self.tls == "ssl":
                smtp: smtplib.SMTP = smtplib.SMTP_SSL(self.host, self.port, timeout=timeout,
                                                      context=ssl.create_default_context())
            else:
                smtp = smtplib.SMTP(self.host, self.port, timeout=timeout)
            with smtp:
                if self.tls == "starttls":
                    smtp.starttls(context=ssl.create_default_context())
                if self.user and self.password:
                    smtp.login(self.user, self.password)
                smtp.send_message(mail)
        except smtplib.SMTPResponseException as exc:
            raise DeliveryError(f"email: SMTP {exc.smtp_code}") from None
        except (OSError, smtplib.SMTPException) as exc:
            raise DeliveryError(f"email: {type(exc).__name__}") from None
