# ocsfify

Normalize AWS CloudTrail log events into [OCSF](https://schema.ocsf.io/) (Open Cybersecurity Schema Framework) v1.1 format.

OCSF is an open-source schema standard co-founded by AWS and Splunk that provides a common language for security telemetry. Normalizing logs to OCSF enables cross-tool correlation, vendor-agnostic detection rules, and consistent analytics across your security data lake. `ocsfify` automates this translation for CloudTrail events.

## Scope

- **Input**: AWS CloudTrail JSON log files
- **Output**: OCSF v1.1 events
- **Supported OCSF classes**:
  - **Class 3002 — API Activity**: All standard CloudTrail API calls
  - **Class 1001 — Authentication**: `ConsoleLogin` and `AssumeRole` events
- **Target OCSF version**: 1.1

See [docs/mapping_table.md](docs/mapping_table.md) for the full field mapping and explicitly out-of-scope fields.

## Installation

```bash
# Clone and install
git clone <repo-url> && cd ocsfify
pip install -e .

# Or install dependencies only
pip install -r requirements.txt
```

## CLI Usage

```bash
# Convert CloudTrail JSON to OCSF JSON Lines (stdout)
ocsfify convert --input cloudtrail.json

# Output as JSON array to a file
ocsfify convert --input cloudtrail.json --output-format json --output-file ocsf_events.json

# With summary stats
ocsfify convert --input cloudtrail.json --summary

# Strict mode (error on missing required OCSF fields)
ocsfify convert --input cloudtrail.json --strict
```

### Options

| Flag | Description | Default |
|---|---|---|
| `--input` | Path to CloudTrail JSON file (required) | — |
| `--output-format` | `jsonl` (JSON Lines) or `json` (array) | `jsonl` |
| `--output-file` | Output file path | stdout |
| `--strict` | Raise error on missing required OCSF fields | off |
| `--summary` | Print conversion summary to stderr | off |

### Example Output (JSON Lines)

```json
{"class_uid": 3002, "class_name": "API Activity", "category_uid": 3, "category_name": "Audit Activity", "time": 1705314000000, "message": "DescribeInstances on ec2.amazonaws.com", "severity_id": 1, "activity_id": 2, "actor": {"user": {"type": "IAMUser", "uid": "AIDAEXAMPLE3", "name": "arn:aws:iam::123456789012:user/charlie"}, "session": {}}, "api": {"operation": "DescribeInstances", "service": {"name": "ec2.amazonaws.com"}, "request": {"uid": "req-006"}}, "cloud": {"account": {"uid": "123456789012"}, "region": "us-east-1"}, "src_endpoint": {"ip": "203.0.113.10"}, "http_request": {"user_agent": "aws-sdk-java/2.20.0"}, "status": "Success", "status_code": null, "unmapped": {"eventVersion": "1.08", "requestParameters": {"instancesSet": {}, "filterSet": {}}, "responseElements": null, "eventType": "AwsApiCall", "recipientAccountId": "123456789012"}}
```

### Summary Output

```
Converted 10 events: 7 api_activity, 3 authentication, 4 high severity
```

## Running Tests

```bash
pytest tests/ -v
```

## Project Structure

```
ocsfify/
├── ocsfify/
│   ├── __init__.py
│   ├── cli.py           # Click CLI
│   ├── mapper.py         # Core CloudTrail → OCSF mapping
│   ├── classifiers.py    # OCSF class and severity classification
│   ├── schema.py         # OCSF dataclasses (3002, 1001)
│   └── exporters.py      # JSON Lines / JSON array output
├── tests/
│   ├── fixtures/
│   │   └── sample_cloudtrail.json
│   ├── test_classifiers.py
│   └── test_mapper.py
├── docs/
│   └── mapping_table.md
├── setup.py
├── requirements.txt
└── README.md
```

## References

- [OCSF Schema Browser](https://schema.ocsf.io/)
- [OCSF GitHub](https://github.com/ocsf)
- [AWS CloudTrail Record Contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
