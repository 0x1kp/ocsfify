"""Click CLI for ocsfify."""

from __future__ import annotations

import json
import sys
from typing import TextIO

import click

from ocsfify.classifiers import classify_event, get_severity
from ocsfify.exporters import export_json, export_jsonl
from ocsfify.mapper import map_event

# Required OCSF fields that must be present when --strict is used.
_REQUIRED_OCSF_FIELDS: list[str] = [
    "class_uid",
    "class_name",
    "category_uid",
    "category_name",
    "time",
    "severity_id",
    "activity_id",
    "actor",
    "api",
    "cloud",
    "status",
]


@click.group()
@click.version_option(package_name="ocsfify")
def cli() -> None:
    """ocsfify — Normalize AWS CloudTrail events into OCSF v1.1 format."""


@cli.command()
@click.option(
    "--input",
    "input_file",
    required=True,
    type=click.Path(exists=True),
    help="Path to a CloudTrail JSON file.",
)
@click.option(
    "--output-format",
    type=click.Choice(["jsonl", "json"], case_sensitive=False),
    default="jsonl",
    show_default=True,
    help="Output format: jsonl (JSON Lines) or json (array).",
)
@click.option(
    "--output-file",
    type=click.Path(),
    default=None,
    help="Output file path. Defaults to stdout.",
)
@click.option(
    "--strict",
    is_flag=True,
    default=False,
    help="Raise an error if any required OCSF field is missing from the output.",
)
@click.option(
    "--summary",
    is_flag=True,
    default=False,
    help="Print a conversion summary after output.",
)
def convert(
    input_file: str,
    output_format: str,
    output_file: str | None,
    strict: bool,
    summary: bool,
) -> None:
    """Convert CloudTrail events to OCSF format."""
    with open(input_file, "r") as f:
        raw_data = json.load(f)

    # CloudTrail files wrap events in {"Records": [...]}
    if isinstance(raw_data, dict) and "Records" in raw_data:
        raw_events: list[dict] = raw_data["Records"]
    elif isinstance(raw_data, list):
        raw_events = raw_data
    else:
        raise click.ClickException(
            "Input file must contain a JSON array or an object with a 'Records' key."
        )

    ocsf_events: list[dict] = []
    for raw_event in raw_events:
        ocsf_event = map_event(raw_event)

        if strict:
            missing = [f for f in _REQUIRED_OCSF_FIELDS if f not in ocsf_event]
            if missing:
                raise click.ClickException(
                    f"Strict mode: missing required OCSF fields: {missing}"
                )

        ocsf_events.append(ocsf_event)

    # Write output
    output: TextIO
    if output_file:
        output = open(output_file, "w")
    else:
        output = sys.stdout

    try:
        if output_format == "jsonl":
            export_jsonl(ocsf_events, output)
        else:
            export_json(ocsf_events, output)
    finally:
        if output_file and output is not sys.stdout:
            output.close()

    # Summary
    if summary:
        api_activity_count = sum(
            1 for e in ocsf_events if e["class_uid"] == 3002
        )
        auth_count = sum(
            1 for e in ocsf_events if e["class_uid"] == 1001
        )
        high_severity_count = sum(
            1 for e in ocsf_events if e["severity_id"] == 4
        )
        click.echo(
            f"Converted {len(ocsf_events)} events: "
            f"{api_activity_count} api_activity, "
            f"{auth_count} authentication, "
            f"{high_severity_count} high severity",
            err=True,
        )


if __name__ == "__main__":
    cli()
