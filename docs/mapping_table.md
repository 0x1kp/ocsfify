# CloudTrail → OCSF Field Mapping

## Implemented Mappings

| CloudTrail Field | OCSF Field | OCSF Class | Notes |
|---|---|---|---|
| _(literal)_ | `class_uid` | 3002 / 1001 | `3002` for API Activity, `1001` for Authentication (ConsoleLogin, AssumeRole) |
| _(literal)_ | `class_name` | 3002 / 1001 | `"API Activity"` or `"Authentication"` |
| _(literal)_ | `category_uid` | Both | Always `3` (Audit Activity) |
| _(literal)_ | `category_name` | Both | Always `"Audit Activity"` |
| `eventTime` | `time` | Both | Converted from ISO-8601 to epoch milliseconds |
| `eventName` + `eventSource` | `message` | Both | Format: `"{eventName} on {eventSource}"` |
| `eventName` | `severity_id` | Both | `4` (High) for security-sensitive events, `1` (Informational) otherwise |
| `eventName` | `activity_id` | Both | Auth: `1` = Logon (ConsoleLogin), `2` = AssumeRole. API: heuristic from prefix (Create→1, Get→2, Update→3, Delete→4) |
| `userIdentity.type` | `actor.user.type` | Both | Direct mapping |
| `userIdentity.principalId` | `actor.user.uid` | Both | Direct mapping |
| `userIdentity.arn` | `actor.user.name` | Both | Direct mapping |
| `userIdentity.sessionContext.sessionIssuer.arn` | `actor.session.issuer` | Both | Only present for assumed-role sessions |
| `eventName` | `api.operation` | Both | Direct mapping |
| `eventSource` | `api.service.name` | Both | Direct mapping |
| `requestID` | `api.request.uid` | Both | Direct mapping |
| `userIdentity.accountId` | `cloud.account.uid` | Both | Direct mapping |
| `awsRegion` | `cloud.region` | Both | Direct mapping |
| `sourceIPAddress` | `src_endpoint.ip` | Both | Direct mapping |
| `userAgent` | `http_request.user_agent` | Both | Direct mapping |
| `errorCode` | `status` | 3002 | `"Success"` if null, `"Failure"` otherwise |
| `responseElements.ConsoleLogin` / `errorCode` | `status` | 1001 | Derived from `responseElements.ConsoleLogin` or `errorCode` |
| `errorCode` | `status_code` | Both | Raw error code string, or `null` on success |
| _(remaining fields)_ | `unmapped` | Both | Dict of all CloudTrail fields not explicitly mapped above |

## High Severity Events (severity_id: 4)

| Event Name | Rationale |
|---|---|
| `StopLogging` | Disabling CloudTrail — defense evasion |
| `DeleteTrail` | Removing audit trail — defense evasion |
| `PutEventSelectors` | Modifying what gets logged — defense evasion |
| `CreateUser` | Creating IAM user — potential persistence |
| `AttachUserPolicy` | Granting permissions — privilege escalation |
| `AttachRolePolicy` | Granting permissions — privilege escalation |
| `CreateAccessKey` | Creating credentials — potential persistence |
| `DeleteBucketPolicy` | Removing access controls — defense evasion |
| `PutBucketPolicy` | Modifying access controls — potential data exfiltration |

## Out-of-Scope Fields

The OCSF v1.1 spec defines many more fields than implemented here. The following are explicitly out of scope for this version:

| OCSF Field | Reason |
|---|---|
| `metadata.*` (version, product, profiles, log_name, etc.) | Not required for MVP; would need CloudTrail metadata enrichment |
| `observables[]` | Requires post-processing / enrichment pipeline |
| `enrichments[]` | Requires external threat intelligence feeds |
| `type_uid` | Composite of `class_uid * 100 + activity_id`; can be derived from existing fields |
| `type_name` | Composite display name; can be derived from existing fields |
| `disposition`, `disposition_id` | Requires additional response analysis beyond status |
| `dst_endpoint.*` | CloudTrail does not provide destination endpoint details |
| `resources[]` | Would require parsing `requestParameters` and `responseElements` per-API |
| `api.version` | CloudTrail `apiVersion` is rarely populated |
| `api.response.*` | Would require parsing `responseElements` per-API |
| `actor.invoked_by` | `userIdentity.invokedBy` — not prioritized for MVP |
| `actor.user.credential_uid` | `userIdentity.accessKeyId` — not prioritized for MVP |
| `cloud.provider`, `cloud.org.*` | Static values; trivial to add but not in scope |
| `malware`, `attacks`, `analytic` | Requires correlation with threat intelligence |
| `raw_data` | Original event preservation; would duplicate input |
