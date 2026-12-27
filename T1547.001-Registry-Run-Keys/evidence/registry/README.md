# Registry Evidence

This directory contains evidence related to Windows Registry modifications observed during the T1547.001 investigation.

## Registry Locations

The investigation examines the following persistence locations:

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`

## Relevant Telemetry

**Sysmon Event ID 13 – Registry Value Set**

This event provides telemetry about registry value modifications and is used to identify changes associated with the simulated persistence mechanism.

## Analysis Objectives

- Identify the modified registry paths and value names.
- Examine the configured execution commands.
- Correlate registry modifications with subsequent process execution.
- Distinguish Run from RunOnce persistence behavior.

## Evidence Handling

Sanitize usernames, hostnames, executable paths, and other environment-specific information before public release.
