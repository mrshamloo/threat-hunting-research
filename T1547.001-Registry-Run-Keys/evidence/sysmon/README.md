# Sysmon Evidence

This directory contains Sysmon telemetry collected during the T1547.001 laboratory investigation.

## Relevant Event IDs

| Event ID | Description |
|---|---|
| 1 | Process Create |
| 7 | Image Loaded |
| 10 | Process Access |
| 13 | Registry Value Set |
| 22 | DNS Query |

## Evidence Guidelines

- Preserve original event timestamps and event identifiers.
- Redact sensitive hostnames, usernames, domains, and internal infrastructure details.
- Do not modify event contents in a way that changes their technical meaning.
- Include only evidence relevant to the documented investigation.

Screenshots and sanitized event exports will be added as supporting evidence.
