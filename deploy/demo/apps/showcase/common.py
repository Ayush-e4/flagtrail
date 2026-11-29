"""What both apps share: templates, money, times."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.templating import Jinja2Templates

HERE = Path(__file__).parent
ET = timezone(timedelta(hours=-5), "ET")  # late November: Eastern Standard Time


def usd(cents: int, whole: bool = False) -> str:
    sign = "−" if cents < 0 else ""
    cents = abs(int(cents))
    return f"{sign}${cents // 100:,}" if whole else f"{sign}${cents // 100:,}.{cents % 100:02d}"


def when(iso: str) -> datetime:
    return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone(ET)


def day(iso: str) -> str:
    return f"{when(iso):%b} {when(iso).day}"


def stamp(iso: str) -> str:
    t = when(iso)
    return f"{t:%B} {t.day}, {t:%Y} at {t:%I:%M %p}".replace(" 0", " ") + " ET"


templates = Jinja2Templates(directory=HERE / "templates")
templates.env.filters.update(usd=usd, day=day, stamp=stamp)
templates.env.globals["v"] = str(int(time.time()))  # stylesheet links change with each start
