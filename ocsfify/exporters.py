"""Export OCSF events as JSON Lines or JSON array."""

from __future__ import annotations

import json
import sys
from typing import IO, Any, Sequence


def export_jsonl(events: Sequence[dict[str, Any]], output: IO[str] = sys.stdout) -> None:
    """Write OCSF events as JSON Lines (one JSON object per line).

    Args:
        events: Sequence of OCSF event dicts.
        output: Writable text stream (defaults to stdout).
    """
    for event in events:
        output.write(json.dumps(event, default=str) + "\n")


def export_json(events: Sequence[dict[str, Any]], output: IO[str] = sys.stdout) -> None:
    """Write OCSF events as a JSON array.

    Args:
        events: Sequence of OCSF event dicts.
        output: Writable text stream (defaults to stdout).
    """
    output.write(json.dumps(list(events), indent=2, default=str) + "\n")
