Threat Hunting Research

## T1547.001 – Registry Run Keys / Startup Folder

**Researcher:** Alireza Shamloo 

**Email:** a.shamloo1414@gmail.com

**Linkedin:** alireza-shamloo

**Focus:** Threat Hunting | Windows Persistence | Detection Engineering  
**Platform:** Windows Server / Sysmon  
**MITRE ATT&CK:** T1547.001  
**Research Type:** Controlled Adversary Simulation & Defensive Investigation

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)

2. [MITRE ATT&CK Technique Overview](#2-mitre-attck-technique-overview)

3. [Threat Hunting Objectives](#3-threat-hunting-objectives)

4. [Laboratory Environment](#4-laboratory-environment)

5. [Adversary Simulation](#5-adversary-simulation)

6. [Threat Hunting Methodology](#6-threat-hunting-methodology)

7. [Telemetry Investigation](#7-telemetry-investigation)

8. [Attack Chain Reconstruction](#8-attack-chain-reconstruction)

9. [Detection Engineering Insights](#9-detection-engineering-insights)

10. [Key Findings](#10-key-findings)

11. [Limitations and Considerations](#11-limitations-and-considerations)

12. [Recommendations](#12-recommendations)

13. [Conclusion](#13-conclusion)

14. [References](#14-references)

---

# 1. Executive Summary

This research investigates Windows persistence mechanisms associated with **MITRE ATT&CK T1547.001 – Registry Run Keys / Startup Folder**.

The primary objective was to simulate adversary behavior in a controlled Windows laboratory environment, generate realistic endpoint telemetry, and evaluate the ability to identify and reconstruct the resulting activity through security event correlation.

A lightweight educational DLL was developed in C and executed through the legitimate Windows binary `rundll32.exe`.

PowerShell was used to create persistence entries under the following Registry locations:

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`

The laboratory payload was designed to retrieve the hostname and username, then generate DNS queries containing controlled test information. An additional DNS marker was used to validate payload execution.

The investigation correlated multiple telemetry sources, including:

- Sysmon Event ID 1 – Process Creation

- Sysmon Event ID 7 – Image Load

- Sysmon Event ID 10 – Process Access

- Sysmon Event ID 13 – Registry SetValue

- Sysmon Event ID 22 – DNS Query

- PowerShell Script Block Logging

The findings demonstrate that the simulated activity can be reconstructed by correlating Registry modifications, process execution, DLL loading, PowerShell activity, and DNS telemetry.

**The central finding is that effective Threat Hunting depends on behavioral correlation and execution context rather than isolated indicators or individual event IDs.**

# 2. MITRE ATT&CK Technique Overview

## 2.1 Technique Description

MITRE ATT&CK classifies Registry Run Keys / Startup Folder under:

- **Tactic:** Persistence

- **Tactic:** Privilege Escalation

- **Technique:** Boot or Logon Autostart Execution

- **Sub-technique:** T1547.001

This technique describes how an adversary can configure Windows to automatically execute a program during user logon by modifying specific Registry locations or placing executable content in Startup directories.

Since these mechanisms are native Windows features, they are also widely used by legitimate applications.

This creates an important detection challenge: the presence of a Run Key does not necessarily indicate malicious activity.

The investigation must consider the execution command, referenced file, user context, process relationships, and subsequent behavior.

## 2.2 Registry Run Keys

The primary Registry locations associated with this technique include:

| Registry Location                                        | Scope                            |
| -------------------------------------------------------- | -------------------------------- |
| `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`     | Current user                     |
| `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce` | Current user, one-time execution |
| `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`     | System-wide                      |
| `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce` | System-wide, one-time execution  |

### Run vs. RunOnce

**Run**

Designed to execute the registered command during subsequent user logons.

**RunOnce**

Designed for one-time execution during the next applicable logon, subject to Windows execution and deletion behavior.

From a Threat Hunting perspective, these mechanisms should be investigated separately because their intended execution patterns are different.

## 2.3 Startup Folder

Windows also supports automatic execution through Startup directories.

Current-user Startup directory:

`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`

Common Startup directory:

`%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup`

Executables, scripts, and shortcuts placed in these directories may execute when the associated user logs on.

Although Startup Folder is part of T1547.001, the practical simulation in this research focuses on Registry Run and RunOnce entries.

## 2.4 Adversary Tradecraft and Masquerading

An adversary may use misleading Registry value names to make persistence entries appear legitimate.

For example, names resembling software updates, security components, or system utilities may reduce the likelihood of immediate suspicion.

However, Registry value names alone are not reliable indicators.

A stronger investigation considers:

- Registry value data.

- Referenced executable or DLL path.

- Digital signature status.

- File location and ownership.

- Parent process.

- User context.

- Subsequent process and network activity.

## 2.5 Documented Threat Actor Usage

MITRE ATT&CK documents the use of this technique by multiple threat groups, including:

- APT18

- APT19

- APT28

- APT29

- APT32

- APT33

- APT37

- APT39

- APT41

These examples demonstrate that Registry-based persistence remains relevant across different adversary operations and malware families.

# 3. Threat Hunting Objectives

Knowing the theoretical behavior of a technique does not necessarily mean that an organization can detect it.

The primary question behind this investigation was:

**If T1547.001 is executed on a monitored Windows endpoint, can the resulting activity be observed, investigated, and reconstructed using available telemetry?**

The research focused on the following objectives:

1. Generate controlled Registry persistence activity.

2. Identify the exact commands responsible for Registry modifications.

3. Validate execution after user logon.

4. Investigate DLL loading through `rundll32.exe`.

5. Analyze process relationships and execution context.

6. Identify DNS activity generated by the laboratory payload.

7. Correlate independent telemetry sources into a coherent attack narrative.

The objective was not simply to generate an alert, but to understand what happened, how it happened, and which artifacts could support the investigation.

# 4. Laboratory Environment

The investigation was conducted in a controlled Windows laboratory environment.

| Component           | Description                     |
| ------------------- | ------------------------------- |
| Operating System    | Windows Server                  |
| Monitoring          | Sysmon                          |
| Scripting           | Windows PowerShell              |
| Payload Development | C                               |
| Execution Mechanism | rundll32.exe                    |
| Persistence         | Registry Run / RunOnce          |
| Investigation       | Windows Event Logs              |
| DNS Validation      | Controlled DNS test environment |

### Laboratory Artifacts

The research generated the following artifacts:

- Custom educational DLL.

- PowerShell persistence simulation script.

- Registry modification events.

- Process creation events.

- DLL loading events.

- Process access telemetry.

- DNS query events.

- PowerShell Script Block records.

# 5. Adversary Simulation

## 5.1 Educational DLL Development

A lightweight DLL was developed in C to simulate selected post-execution behaviors.

The DLL exported the `DllRegisterServer` function and was invoked through `rundll32.exe`.

The laboratory payload performed the following actions:

1. Retrieved the computer hostname using `GetComputerNameA`.

2. Retrieved the current username using `GetUserNameA`.

3. Constructed a laboratory identification string.

4. Generated DNS queries containing the test information.

5. Generated an additional execution-validation marker.

The purpose was to produce observable telemetry for defensive investigation.

The DLL was not designed as a production malware sample.

## 5.2 Persistence Simulation

PowerShell was used to create two Registry entries under the current user's Registry hive.

The values referenced the laboratory DLL through `rundll32.exe`.

The resulting execution command followed this pattern:

`rundll32.exe "<DLL_PATH>",DllRegisterServer`

The two Registry entries were:

- `microsoftAdobeRun`

- `microsoftAdobeRunOnce`

The DLL was stored in a user-accessible development directory.

This was intentional because the investigation also examined how file location and signature status contribute to behavioral risk assessment.

## 5.3 Execution Validation

After creating the persistence entries, the laboratory environment was used to validate execution through the associated user logon.

The investigation then examined whether the expected process creation, DLL loading, and DNS activity appeared in the available telemetry.

# 6. Threat Hunting Methodology

The investigation followed a hypothesis-driven approach.

Instead of treating an individual event as definitive evidence, multiple related events were correlated using timestamps, Process GUIDs, process IDs, image paths, and user context.

### 6.1 Hunting Hypothesis

A suspicious Registry Run or RunOnce entry referencing a DLL executed through `rundll32.exe` may lead to a sequence of related process and DNS activities.

If sufficient telemetry is available, these behaviors should be correlated to reconstruct the execution chain.

### 6.2 Expected Behavioral Sequence

The expected investigation sequence was:

1. PowerShell creates Registry persistence.

2. Windows processes the registered entry during user logon.

3. `rundll32.exe` executes the referenced DLL.

4. The DLL generates subsequent process activity.

5. PowerShell performs DNS resolution.

6. Sysmon records the resulting DNS queries.

### 6.3 Telemetry Sources

| Event / Source                  | Purpose                                                     |
| ------------------------------- | ----------------------------------------------------------- |
| Sysmon Event ID 13              | Detect Registry modifications                               |
| PowerShell Script Block Logging | Identify the commands responsible for modifications         |
| Sysmon Event ID 1               | Reconstruct process creation and parent-child relationships |
| Sysmon Event ID 7               | Verify DLL loading                                          |
| Sysmon Event ID 10              | Investigate process access behavior                         |
| Sysmon Event ID 22              | Identify DNS queries                                        |

This combination provides visibility across persistence, execution, DLL loading, and network-related activity.

# 7. Telemetry Investigation

## 7.1 Registry Modification – Sysmon Event ID 13

The first investigation stage focused on Registry SetValue events.

Two Registry modifications were observed within the same execution scenario.

The affected locations were:

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`

Both entries referenced the same DLL execution command.

The recorded value names were:

- `microsoftAdobeRun`

- `microsoftAdobeRunOnce`

The Registry values referenced:

`rundll32.exe "<DLL_PATH>",DllRegisterServer`

### Hunting Insight

A Registry modification alone is not sufficient to establish malicious behavior.

However, the combination of:

- PowerShell execution.

- Run and RunOnce modification.

- DLL reference.

- A user-accessible file location.

- Subsequent execution through rundll32.exe.

Provides much stronger investigative context.

An additional observation was that Sysmon represented the Registry path through the user's SID under `HKEY_USERS`, rather than directly displaying the logical HKCU representation.

This is important when correlating Registry telemetry with user identity.

## 7.2 PowerShell Script Block Logging

PowerShell Script Block Logging provided important context about how the persistence entries were created.

The recorded Script Block exposed the use of:

`New-ItemProperty`

It also revealed the Registry paths, value names, DLL path, and execution command.

This provided an important distinction:

| Telemetry               | Investigation Question |
| ----------------------- | ---------------------- |
| Sysmon Event ID 13      | What changed?          |
| PowerShell Script Block | How was it changed?    |

Correlating these sources allows the analyst to understand not only the resulting Registry state but also the command responsible for creating it.

### Detection Insight

A useful behavioral correlation hypothesis is:

`PowerShell Script Block`

- `New-ItemProperty`

- `Run / RunOnce`

- `rundll32.exe`

This is more resilient than relying exclusively on a specific Registry value name.

## 7.3 Process Creation – Sysmon Event ID 1

After validating the Registry modifications, the next question was whether the registered DLL was actually executed.

Sysmon Event ID 1 provided the required process creation evidence.

Observed execution:

| Field           | Observed Value                     |
| --------------- | ---------------------------------- |
| Timestamp       | 2026-08-22 11:40:59.782 UTC        |
| Image           | `C:\Windows\System32\rundll32.exe` |
| Process ID      | 4212                               |
| User            | `LAB-HUNT\Hunter`                  |
| Integrity Level | Medium                             |
| Parent Image    | `C:\Windows\explorer.exe`          |
| Description     | Windows host process (Rundll32)    |

The command line referenced the laboratory DLL and the exported `DllRegisterServer` function.

This observation confirmed that the Windows process responsible for invoking the DLL was created.

The execution occurred shortly after the Registry modification activity.

### Hunting Insight

The presence of `rundll32.exe` alone should not trigger a malicious verdict.

It is a legitimate Windows binary and is frequently used by normal applications.

The investigation becomes more meaningful when the command line, DLL path, file reputation, signature status, and subsequent behavior are considered together.

## 7.4 Process Relationships and Command-Line Analysis

Further investigation identified additional processes created by `rundll32.exe`.

Two `cmd.exe` instances were observed.

Their command lines invoked PowerShell with the following characteristics:

- `-NoProfile`

- `-WindowStyle Hidden`

- `Resolve-DnsName`

One command was associated with the execution-validation marker.

The other contained the laboratory host and username information.

The parent process information linked these `cmd.exe` instances to the `rundll32.exe` process executing the DLL.

### Hunting Insight

This finding demonstrates why parent-child process analysis is important.

A process may be legitimate in isolation but suspicious within a particular execution chain.

The investigation should consider:

- Parent image.

- Parent command line.

- Child image.

- Child command line.

- Process GUID.

- User context.

- Execution timestamp.

The relationship between these artifacts provides more useful context than a simple process-name detection rule.

## 7.5 DLL Loading – Sysmon Event ID 7

The next step was to verify whether the referenced DLL was actually loaded.

Sysmon Event ID 7 confirmed that `rundll32.exe` loaded the laboratory DLL.

Observed evidence:

| Field            | Value                       |
| ---------------- | --------------------------- |
| Timestamp        | 2026-08-22 11:41:00.222 UTC |
| Process          | `rundll32.exe`              |
| Process ID       | 6176                        |
| Loaded Image     | `microsoftAdobe.dll`        |
| Signed           | False                       |
| Signature Status | Unavailable                 |
| User             | `LAB-HUNT\Hunter`           |

The recorded SHA-256 hash was:

`79C15D5A0C76E276625692E970DBDDF9BA667B5C50A981A52CFEF4E989E38E28`

This event provided direct evidence that the DLL was loaded into the process.

### Signature Analysis

An unsigned DLL is not automatically malicious.

However, its risk significance increases when combined with other suspicious characteristics:

- A user-accessible development directory.

- Execution through rundll32.exe.

- Registry-based persistence.

- Unusual process relationships.

- Subsequent DNS activity.

Signature status should therefore be treated as a contextual risk factor rather than a final verdict.

## 7.6 Process Access – Sysmon Event ID 10

Sysmon Event ID 10 was also observed during the execution sequence.

The relevant telemetry showed:

| Field             | Value                       |
| ----------------- | --------------------------- |
| Timestamp         | 2026-08-22 11:41:00.832 UTC |
| Source Image      | `rundll32.exe`              |
| Source Process ID | 6176                        |
| Target Image      | `cmd.exe`                   |
| Target Process ID | 6380                        |
| Granted Access    | `0x1fffff`                  |

The CallTrace included references to the laboratory DLL.

This made the event useful as supporting evidence for the investigation.

However, Event ID 10 is not equivalent to process creation, nor does it independently prove malicious process injection.

Its significance in this scenario comes from the surrounding process and execution context.

## 7.7 DNS Activity – Sysmon Event ID 22

The next investigation stage focused on the DNS activity generated by the laboratory payload.

Two relevant DNS queries were observed.

### Query 1 – Execution Validation

| Field         | Value                          |
| ------------- | ------------------------------ |
| Timestamp     | 2026-08-22 11:41:01.489 UTC    |
| Process       | `powershell.exe`               |
| Process ID    | 6484                           |
| Query Name    | `alive.[REDACTED_TEST_DOMAIN]` |
| Query Status  | 0                              |
| Query Results | 127.0.0.1                      |

This query was designed as an execution-validation marker.

### Query 2 – Laboratory Identification

| Field         | Value                                            |
| ------------- | ------------------------------------------------ |
| Timestamp     | 2026-08-22 11:41:00.818 UTC                      |
| Process       | `powershell.exe`                                 |
| Process ID    | 6248                                             |
| Query Name    | `CN-LAB-HUNT_User-Hunter.[REDACTED_TEST_DOMAIN]` |
| Query Status  | 0                                                |
| Query Results | 127.0.0.1                                        |

The second query contained the simulated hostname and username information.

### Hunting Insight

This was one of the most valuable observations in the investigation.

The DNS query name exposed the laboratory identification string generated by the DLL.

This demonstrates how DNS telemetry can provide visibility into data embedded in query names.

The recorded result was `127.0.0.1`; therefore, the evidence confirms DNS query generation and endpoint telemetry, not successful external delivery or receipt of data.

## 7.8 PowerShell Script Block – DNS Resolution

PowerShell Script Block Logging provided additional confirmation of the DNS commands.

Two separate Script Blocks were observed:

- A DNS query containing the execution-validation marker.

- A DNS query containing the simulated hostname and username.

The recorded commands used `Resolve-DnsName`.

This connected the process creation evidence to the DNS telemetry.

The correlation between the command line, Script Block records, and Sysmon Event ID 22 provided a stronger explanation of the observed behavior.

# 8. Attack Chain Reconstruction

By correlating the collected Sysmon and PowerShell telemetry, the simulated execution chain could be reconstructed.

## 8.1 Behavioral Sequence

| Stage | Activity                            | Evidence                            |
| ----- | ----------------------------------- | ----------------------------------- |
| 1     | Persistence creation                | Sysmon 13 + PowerShell Script Block |
| 2     | User logon and automatic execution  | Process Creation                    |
| 3     | DLL execution through rundll32.exe  | Sysmon 1                            |
| 4     | DLL loading                         | Sysmon 7                            |
| 5     | Subsequent process activity         | Sysmon 1                            |
| 6     | Supporting process-access telemetry | Sysmon 10                           |
| 7     | DNS resolution commands             | PowerShell Script Block             |
| 8     | DNS query generation                | Sysmon 22                           |

## 8.2 Reconstructed Attack Narrative

The investigation identified the following sequence:

1. PowerShell created two Registry entries under Run and RunOnce.

2. Both entries referenced the laboratory DLL through `rundll32.exe`.

3. Following user logon, `rundll32.exe` was created.

4. Sysmon Event ID 7 confirmed that the DLL was loaded.

5. The DLL initiated subsequent process activity involving `cmd.exe`.

6. The resulting command execution invoked PowerShell and `Resolve-DnsName`.

7. PowerShell Script Block Logging exposed the DNS resolution commands.

8. Sysmon Event ID 22 recorded the associated DNS queries.

This reconstruction was possible because multiple independent telemetry sources supported different stages of the same activity.

**The investigation therefore went beyond identifying an isolated suspicious event and established a coherent behavioral narrative.**

# 9. Detection Engineering Insights

## 9.1 Behavioral Correlation

One of the most important findings was the value of correlating behaviors instead of relying on individual indicators.

For example:

`Registry Modification`

- `PowerShell Execution`

- `rundll32.exe`

- `Unsigned DLL`

- `User-Writable Path`

- `Unusual Child Process`

- `DNS Activity`

Together, these behaviors provide stronger investigative context.

## 9.2 Process Context Matters

Legitimate Windows binaries can be abused as part of suspicious execution chains.

In this scenario:

- `rundll32.exe` was a legitimate Windows binary.

- `cmd.exe` was a legitimate Windows binary.

- `powershell.exe` was a legitimate Windows component.

Their presence alone does not establish malicious activity.

The suspicious context emerged from their relationships, command lines, DLL loading, and surrounding persistence activity.

## 9.3 Registry and PowerShell Correlation

Sysmon Event ID 13 identifies Registry changes.

PowerShell Script Block Logging can reveal the commands that produced those changes.

Combining the two allows an analyst to investigate both the result and the underlying execution intent.

## 9.4 Signature Status Is Not a Verdict

An unsigned DLL should not automatically be classified as malware.

Instead, signature status should be combined with:

- File path.

- File metadata.

- Hash reputation.

- Parent process.

- Execution command.

- Registry persistence.

- Network behavior.

## 9.5 DNS as a Behavioral Artifact

DNS telemetry can expose more than domain resolution.

In controlled investigations, query names can also reveal information embedded in the requested hostname.

This makes DNS visibility valuable when investigating suspicious script execution and unusual process activity.

# 10. Key Findings

The investigation produced the following findings:

| Finding                                      | Evidence                | Significance                                  |
| -------------------------------------------- | ----------------------- | --------------------------------------------- |
| Two persistence entries were created         | Sysmon 13               | Registry-based persistence was observable     |
| Persistence creation commands were recorded  | PowerShell Script Block | The creation mechanism was identifiable       |
| rundll32.exe was executed                    | Sysmon 1                | Process execution was confirmed               |
| The laboratory DLL was loaded                | Sysmon 7                | DLL loading was directly observable           |
| The DLL was unsigned                         | Sysmon 7                | Additional contextual risk factor             |
| Process access activity was observed         | Sysmon 10               | Supporting execution evidence                 |
| Additional cmd.exe processes were created    | Sysmon 1                | Process relationships could be investigated   |
| DNS commands were recorded                   | PowerShell Script Block | DNS execution behavior was identifiable       |
| DNS queries contained laboratory information | Sysmon 22               | Payload-generated DNS activity was observable |

# 11. Limitations and Considerations

Several considerations are important when interpreting the results.

### 11.1 Laboratory Scope

The investigation was performed in a controlled environment.

The results demonstrate the visibility of the simulated behavior and should not be interpreted as proof of detection coverage across every Windows configuration.

### 11.2 Event Configuration

Sysmon Event IDs are dependent on the active configuration.

For example, Event ID 7 and Event ID 10 may not be collected in every environment.

Security teams should validate their logging configuration before relying on these events.

### 11.3 False Positives

Legitimate applications may use:

- Registry Run Keys.

- rundll32.exe.

- PowerShell.

- Unsigned internal DLLs.

- DNS resolution.

Therefore, detection logic should use contextual correlation and appropriate baselining.

### 11.4 DNS Validation

The recorded DNS results were loopback addresses.

The experiment validates DNS query generation and logging, not successful communication with an external collection server.

### 11.5 Technique Coverage

Although T1547.001 includes both Registry Run Keys and Startup Folder, the practical experiment documented here focuses on Registry Run and RunOnce.

Startup Folder behavior was covered in the technique analysis, not in the same experimental execution chain.

# 12. Recommendations

Based on the investigation, the following defensive recommendations are proposed.

**1. Monitor Registry Autostart Locations**

Collect and investigate changes to known Run and RunOnce locations.

**2. Enable PowerShell Script Block Logging**

This provides visibility into the commands responsible for suspicious Registry modifications and subsequent execution activity.

**3. Monitor rundll32.exe Execution Context**

Investigate unusual DLL paths, command-line arguments, file locations, and parent-child relationships.

**4. Correlate Process and DLL Telemetry**

Use Sysmon Event ID 1 and Event ID 7 to establish whether suspicious DLL execution actually occurred.

**5. Investigate DNS Activity**

Correlate DNS queries with the originating process, command line, user context, and preceding execution activity.

**6. Use Multi-Event Detection Logic**

Avoid treating an individual event as a definitive malicious verdict.

Prioritize sequences of related behaviors.

**7. Maintain Appropriate Telemetry Coverage**

Review Sysmon configuration and PowerShell logging policies to ensure that relevant security events are collected and retained.

# 13. Conclusion

This research demonstrated how a common Windows persistence technique can generate a chain of observable endpoint activities.

By developing a controlled educational DLL, simulating Registry persistence, and investigating the resulting telemetry, it was possible to reconstruct the execution sequence across multiple security data sources.

The most important outcome was not simply identifying a suspicious Registry modification or an unusual process.

It was understanding how these events were connected.

The correlation of Sysmon Event IDs 1, 7, 10, 13, and 22 with PowerShell Script Block Logging provided the necessary context to reconstruct the simulated attack chain.

**Effective Threat Hunting is not just about finding suspicious events. It is about connecting behaviors, validating hypotheses, and reconstructing what actually happened.**

---

# 14. References

- [MITRE ATT&CK – T1547.001](https://attack.mitre.org/techniques/T1547/001/)

- [MITRE ATT&CK – T1547](https://attack.mitre.org/techniques/T1547/)

- [MITRE ATT&CK – Detection Strategies](https://attack.mitre.org/detectionstrategies/)

- [Microsoft Sysmon Documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

- [Microsoft PowerShell Logging](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows)

---

**Author:** Alireza Shamloo  
**Research Area:** Threat Hunting | SOC Analytics | Detection Engineering | Windows Security

**Disclaimer:** This research was conducted in a controlled laboratory environment for educational and defensive cybersecurity purposes. All simulated activity was performed on authorized test systems. Sensitive laboratory identifiers and operational endpoints have been sanitized from this public version.

