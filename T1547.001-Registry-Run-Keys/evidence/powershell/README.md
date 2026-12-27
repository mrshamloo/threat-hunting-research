# PowerShell Evidence

This directory contains PowerShell execution and logging evidence collected during the controlled T1547.001 investigation.

## Evidence Sources

- PowerShell Script Block Logging
- PowerShell execution records
- Relevant process command-line information
- Supporting screenshots and sanitized event exports

## Analysis Objectives

The collected evidence is used to:

1. Identify PowerShell execution associated with the simulated persistence mechanism.
2. Examine command-line arguments and execution context.
3. Correlate PowerShell activity with relevant Sysmon events.
4. Reconstruct the observed execution sequence.

## Evidence Handling

All evidence must be sanitized before public release.

Real domains, internal hostnames, usernames, sensitive paths, and organizational identifiers must be redacted without altering the technical meaning of the records.
