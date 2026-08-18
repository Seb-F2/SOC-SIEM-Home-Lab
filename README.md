# SOC / SIEM Home Lab Investigation Project

Practical SOC and SIEM home lab focused on **Windows endpoint monitoring, alert investigation, event correlation and detection engineering** using **Wazuh, Windows 11, Sysmon and Microsoft Defender**.

This project was developed to gain hands-on experience with the investigative process used within a Security Operations Centre (SOC), moving beyond simply generating alerts and instead analysing the underlying telemetry to determine what actually occurred.

> **Detection → Evidence Review → Event Reconstruction → Analyst Assessment → Response**

---

## Project Overview

The lab was built in **Oracle VirtualBox** and uses Wazuh as the central SIEM and security monitoring platform.

The environment consists of:

* **Wazuh v4.14.7** – SIEM, alerting and investigation platform
* **Windows 11 Enterprise** – monitored endpoint
* **Sysmon** – enhanced Windows process telemetry
* **Microsoft Defender Antivirus** – endpoint malware detection and remediation
* **Kali Linux** – available for future controlled security testing
* **Oracle VirtualBox** – virtualised lab environment

The systems communicate through an isolated VirtualBox NAT network.

```text
Windows 11 Endpoint
        │
        ▼
   Wazuh Agent
        │
        ▼
   Wazuh Manager
        │
        ▼
      Filebeat
        │
        ▼
      Indexer
        │
        ▼
 Wazuh Threat Hunting
```

---

## Investigations

Five controlled investigations were completed, increasing in technical depth and requiring different forms of endpoint and SIEM analysis.

### 1. File Integrity Monitoring

Configured real-time Wazuh File Integrity Monitoring for a controlled Windows directory and investigated changes to a monitored text file.

Key analysis included:

* File creation and modification
* File size changes
* MD5, SHA-1 and SHA-256 checksum changes
* File-content differences
* Wazuh Rule 550
* Alert severity versus actual security context

**Final classification:** Benign True Positive – Authorised File Modification

---

### 2. Repeated Authentication Failures Followed by Successful Logon

Generated three deliberately failed authentication attempts followed by a successful login using a controlled local account.

The investigation correlated:

* Windows Event ID **4625** – failed logon
* Windows Event ID **4624** – successful logon
* Wazuh Rules **60122** and **60118**
* Authentication status and substatus codes
* Logon Type 2
* Target and initiating accounts
* IPv6 loopback address `::1`
* Local versus remote authentication context

The investigation demonstrated how a suspicious-looking sequence can be reconstructed before deciding whether malicious activity occurred.

**Final classification:** Benign True Positive – Controlled Authentication Testing

---

### 3. PowerShell Process Execution and Custom Sysmon Detection

Deployed and configured **Sysmon** to provide detailed Windows process-creation telemetry.

Controlled PowerShell activity was generated using options including:

```text
-NoProfile
-ExecutionPolicy Bypass
-EncodedCommand
```

Default Sysmon Event ID 1 telemetry was found to operate under a Level 0 Wazuh base rule, so a custom detection rule was created to promote PowerShell process creation into an analyst-visible alert.

```xml
<group name="windows,sysmon,powershell,">
  <rule id="100100" level="10">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image">powershell.exe$</field>
    <description>PowerShell process creation detected by custom Sysmon rule</description>
  </rule>
</group>
```

The investigation also required troubleshooting the SIEM pipeline after the custom alert was successfully generated on the Wazuh manager but did not initially appear within Threat Hunting.

The issue was traced to a failed **Filebeat** service following an earlier disk-space incident.

The complete pipeline was then validated:

```text
Windows Endpoint
      ↓
Sysmon Event ID 1
      ↓
Wazuh Agent
      ↓
Wazuh Manager
      ↓
Custom Rule 100100
      ↓
Filebeat
      ↓
Indexer
      ↓
Threat Hunting
```

Additional analysis included:

* PowerShell command lines
* Parent-child process relationships
* Process hashes
* User context
* Integrity level
* Sysmon Process GUIDs
* Custom Wazuh rule development and validation

**Final classification:** Benign True Positive – Controlled PowerShell Process Execution

---

### 4. Privileged Local Group Modification

Investigated the controlled addition of a standard local account to the Windows **Administrators** group.

The investigation included:

* Establishing the account privilege baseline
* Windows Event ID **4732**
* Wazuh Rule **60154**
* Level 12 alert analysis
* Initiating user identification
* Privileged group identification
* SID analysis and resolution
* Verification that administrative privileges had genuinely changed
* Restoration of the original privilege state after testing

The event demonstrated how privileged group modifications can represent genuine security-relevant activity while still requiring contextual investigation before being classified as malicious.

**Final classification:** Benign True Positive – Authorised Local Administrator Group Modification

---

### 5. Microsoft Defender EICAR Detection and Remediation

Integrated the **Microsoft Defender Operational event channel** with Wazuh and generated a controlled antivirus detection using the non-malicious **EICAR test file**.

The investigation correlated:

* Microsoft Defender Event ID **1116** – malware detection
* Microsoft Defender Event ID **1117** – remediation
* Wazuh Rule **62123**
* Level 12 alert severity
* Threat classification
* File path
* Associated PowerShell process
* User context
* Real-time protection telemetry
* Successful quarantine

Microsoft Defender successfully detected and quarantined the test file with no further remediation required.

**Final classification:** Benign True Positive – Controlled EICAR Antivirus Detection

---

## Key Skills Demonstrated

This project provided practical experience with:

* SIEM deployment and monitoring
* Wazuh Threat Hunting
* Windows endpoint telemetry
* Windows Security Event analysis
* File Integrity Monitoring
* Authentication-event correlation
* Sysmon deployment and analysis
* PowerShell process investigation
* Custom Wazuh detection-rule development
* Detection engineering
* Parent-child process analysis
* Privileged-account monitoring
* SID resolution
* Microsoft Defender telemetry
* Malware-alert triage
* Alert severity and contextual risk assessment
* Event reconstruction
* SIEM pipeline troubleshooting
* Analyst classification and response recommendations

---

## Key Learning Outcome

A central lesson throughout the project was that an alert should be treated as **evidence requiring investigation rather than automatic proof of compromise**.

Several investigations generated high-severity alerts, including Wazuh Level 10 and Level 12 detections. However, analysis of the underlying endpoint telemetry established that the activities had been deliberately generated within the controlled laboratory environment.

The project therefore focused on the distinction between:

```text
Security Detection ≠ Confirmed Security Incident
```

and reinforced the importance of context, correlation and evidence-based analyst decision-making.

---

## Full Investigation Report

The complete project report contains the laboratory setup, configuration steps, screenshots, event evidence, investigation timelines, analyst assessments, risk summaries and response recommendations.

**[View the full SOC / SIEM Home Lab Investigation Report](SOC-SIEM-Home-Lab-Investigation-Report.pdf.pdf)**

---

## Future Development

Potential future extensions to the laboratory include:

* Network reconnaissance and port-scanning detection
* Remote authentication testing from Kali Linux
* More selective PowerShell detection rules
* Encoded and obfuscated command detection
* Suspicious parent-child process detections
* Persistence and scheduled-task monitoring
* Registry modification detection
* Additional privilege-escalation scenarios
* Network connection telemetry
* Multi-endpoint event correlation
* Additional custom Wazuh rules
* MITRE ATT&CK-focused investigations

---

## Disclaimer

All activity documented in this project was performed within a **controlled and isolated virtual laboratory environment** for educational and cybersecurity training purposes.

No testing was conducted against production systems or infrastructure without authorisation.
