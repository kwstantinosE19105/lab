# Wazuh Endpoint Security: Windows Agent, Sysmon and Custom Detection

> **SOC Engineering Home Lab** · Technical module 06 · **Validated:** 10 December 2026  
> **Platform:** Wazuh 4.14.11 · Windows Server 2016 Datacenter · Microsoft Sysmon  
> **Status:** Agent enrollment, Sysmon ingestion and a custom behavioral detection **verified**. Advanced response controls are **planned**, not yet claimed.

[← Main project](../README.md) · [DET-001: Whoami detection](../detections/windows-whoami-t1033.md) · [Source rule XML](../detections/rules/soc_windows_discovery_rules.xml) · [Evidence index](../screenshots/README.md)

## Executive summary

This module documents the deployment of Wazuh endpoint monitoring in a small, isolated SOC training network. I installed and enrolled a Wazuh agent on Windows Server 2016, enabled collection of the **Microsoft-Windows-Sysmon/Operational** event channel, validated process creation telemetry, and deployed a custom rule for **`whoami.exe` execution**.

The main outcome is not simply that software was installed. **I verified the entire detection path:**

```text
Windows process activity
  → Microsoft Sysmon (Event ID 1)
  → Windows Wazuh Agent (ID 002)
  → Wazuh Manager (192.168.50.20)
  → Custom XML rule 100101 (level 5)
  → Wazuh Threat Hunting (2 matching alerts)
```

![Two Wazuh custom detection hits](../screenshots/detections/wazuh-custom-whoami-rule-two-hits.webp)

**Figure 1. Detection validation.** A search for rule `100101` returned **two level-5 alerts** associated with the Windows lab endpoint. This demonstrates that the custom rule triggered; it does not, by itself, indicate malicious activity or disclose the full raw event context for either hit.

---

## 1. Objectives and scope

The goals of this implementation were to:

1. Enroll a Windows endpoint in a self-managed Wazuh installation and confirm its live agent status.
2. Collect Sysmon events while retaining existing Windows Security, System and Application event configurations.
3. Validate **event creation locally**, **agent channel subscription**, and **Wazuh-side alert generation** as separate milestones.
4. Create a testable, readable custom rule with a MITRE ATT&CK mapping.
5. Document actual failures and fixes, along with screenshot evidence after each important successful milestone.

**Scope boundary:** Wazuh provides endpoint monitoring, detection, integrity monitoring and response extensibility. This project describes an **XDR-style lab**; it does **not** claim enterprise-wide XDR correlation, native endpoint isolation or automated threat containment without tested integrations.

## 2. Lab inventory and architecture

| Component | Address / identity | Purpose | Evidence level |
|---|---|---|---|
| Wazuh Manager | `192.168.50.20` | Central agent communication and rule evaluation | Windows agent connected |
| Wazuh Dashboard | Wazuh 4.14.11 | Agent status and Threat Hunting | Dashboard screenshots |
| Windows Server 2016 Datacenter | `192.168.50.102` | Monitored endpoint and controlled test host | Local + remote verification |
| Wazuh Windows Agent | ID **`002`**, name **`WIN-VF2KDBDPTVK`** | Endpoint collection and communication | **Active** |
| Sysmon | `Microsoft-Windows-Sysmon/Operational` | Process telemetry | Event ID 1 locally confirmed |
| Wazuh rule | ID **`100101`**, level **5** | Whoami execution alert | **2 alerts** |
| Ubuntu agent | `linuxq`, `192.168.50.100` | Separate Linux endpoint in lab | **Disconnected** in a captured snapshot |
| QRadar SIEM | `192.168.50.10` | Parallel SIEM integration through WinCollect | Windows logs to QRadar verified separately |

### Data-flow topology

```mermaid
flowchart LR
    A[Windows Server 2016<br/>192.168.50.102] --> B[Sysmon<br/>Event ID 1]
    B --> C[Wazuh Agent<br/>ID 002]
    C -->|TCP 1514| D[Wazuh Manager<br/>192.168.50.20]
    D --> E[Rule 100101<br/>Whoami execution]
    E --> F[Threat Hunting<br/>2 level-5 alerts]
    A --> G[WinCollect]
    G --> H[QRadar SIEM<br/>192.168.50.10]
```

**Architecture note:** WinCollect-to-QRadar is an independently verified log-collection path. This documentation does **not** claim that Sysmon alerts were forwarded from Wazuh to QRadar, nor that WinCollect itself collected Sysmon events successfully.

## 3. Windows agent installation and enrollment

### 3.1 Deployment configuration

I used the Wazuh Dashboard's **Deploy new agent** workflow and selected the Windows MSI (32/64-bit) package. The intended configuration was:

```text
Wazuh agent package:  4.14.11
Manager address:      192.168.50.20
Requested agent name: Windows-Server-2016
Agent group:          default
Endpoint:             Windows Server 2016, 192.168.50.102
```

The endpoint ultimately enrolled as **`WIN-VF2KDBDPTVK`**, its actual Windows hostname, **not** the requested friendly name. That is the identity shown by the validated dashboard screenshot and used in this repository.

### 3.2 Network and installation issues

The first installation attempt failed because `packages.wazuh.com` could not be resolved. DNS resolution later succeeded, but a further test showed **TCP/443 connectivity failed** from the Windows VM. Separately, pfSense had lost its WAN IPv4 address and default route. After the firewall's WAN connectivity was restored, the agent installer was ultimately present on the Windows endpoint and the agent service was installed.

The MSI was installed in the lab using the Windows installer with the Wazuh manager and agent-name properties. The initial local configuration nevertheless contained an unusable manager address, `0.0.0.0`. I therefore verified the actual configuration rather than assuming the installer settings had been applied.

> **Troubleshooting lesson:** DNS resolution, outbound HTTPS, MSI installation, service state and Wazuh enrollment are distinct checks. A successful result at one layer does not prove the next.

### 3.3 Correcting the manager address

The Windows agent configuration file is:

```text
C:\Program Files (x86)\ossec-agent\ossec.conf
```

I edited the existing `<client>` configuration in an elevated text editor and changed only the manager address to `192.168.50.20`. Relevant excerpt:

```xml
<client>
  <server>
    <address>192.168.50.20</address>
    <port>1514</port>
    <protocol>tcp</protocol>
  </server>
  <config-profile>windows, windows2016, windows-server, windows-server-2016</config-profile>
  <crypto_method>aes</crypto_method>
  <notify_time>20</notify_time>
  <time-reconnect>60</time-reconnect>
  <auto_restart>yes</auto_restart>
</client>
```

**Important:** This is the applicable excerpt, not a replacement for the entire configuration file. Preserve the existing `<ossec_config>` root and other monitored channels.

### 3.4 Verify Windows service state

Run in **PowerShell as Administrator**:

```powershell
Start-Service WazuhSvc
Get-Service WazuhSvc
```

The observed result was **`Running WazuhSvc`**.

![Wazuh Windows service running](../screenshots/wazuh/wazuh-service-running.webp)

**Figure 2. Service-level validation.** The Windows Wazuh service is running. This alone does not establish that the agent successfully registered with the manager.

### 3.5 Verify enrollment from the manager

In **Wazuh → Endpoints**, the Windows endpoint appeared with the following information:

```text
Agent ID:       002
Agent name:     WIN-VF2KDBDPTVK
IPv4 address:   192.168.50.102
Operating OS:   Microsoft Windows Server 2016 Datacenter
Wazuh version:  v4.14.11
Group:          default
Status:         active
```

![Wazuh dashboard showing Windows agent 002 Active](../screenshots/wazuh/windows-agent-active.webp)

**Figure 3. Enrollment checkpoint.** The agent reached **Active** state in Wazuh. This is stronger evidence of connectivity than a running Windows service alone. A previously observed **Disconnected** Ubuntu agent must not be presented as continuously online.

## 4. Sysmon telemetry collection

### 4.1 Why Sysmon?

Sysmon adds structured process telemetry to Windows Event Logs. **Event ID 1** records process creation, including executable/image and other process context; **Event ID 5** records process termination. The availability of particular fields depends on Sysmon configuration and the emitted event.

Sysmon was installed on the Windows lab machine before this Wazuh integration. Its service was verified running, and events were visible under the Operational channel in Event Viewer.

### 4.2 Configure Wazuh to read the Sysmon channel

In the existing Windows agent `ossec.conf`, I added the following **inside the root `<ossec_config>` element**, alongside existing Windows event collection settings:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Do **not** remove existing `Security`, `System` or `Application` `<localfile>` sections. After saving the file, restart the Windows agent:

```powershell
Restart-Service WazuhSvc
Get-Service WazuhSvc
```

![Wazuh agent Sysmon event channel configuration](../screenshots/wazuh/windows-sysmon-config.png)

**Figure 4. Configuration evidence.** The Sysmon `<localfile>` entry is present immediately before an existing Windows Security collection block, demonstrating that monitoring was added rather than replacing the original collection settings.

### 4.3 Validate the agent subscribed to Sysmon

The Windows agent's local diagnostic file is:

```text
C:\Program Files (x86)\ossec-agent\ossec.log
```

Validation command:

```powershell
Get-Content 'C:\Program Files (x86)\ossec-agent\ossec.log' -Tail 80 |
  Select-String -Pattern 'Sysmon|eventchannel|error|warn'
```

Observed message:

```text
wazuh-agent: INFO: (1951): Analyzing event log: 'Microsoft-Windows-Sysmon/Operational'.
```

![Wazuh logs confirming Sysmon channel monitoring](../screenshots/wazuh/sysmon-channel-collected.webp)

**Figure 5. Channel-subscription checkpoint.** The agent reports that it is analyzing the Sysmon Operational log. This is evidence of collection setup, **not by itself proof that every event creates an alert**.

### 4.4 Generate controlled process telemetry

On the isolated Windows endpoint, I ran:

```powershell
Start-Process cmd.exe -ArgumentList '/c whoami'

Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1
} -MaxEvents 5 | Select-Object TimeCreated, Id, Message
```

The query returned recent **Event ID 1** process creation entries.

![Local Sysmon process creation events](../screenshots/wazuh/sysmon-event-id-1-locally.webp)

**Figure 6. Local telemetry checkpoint.** Windows produced Sysmon Event ID 1 entries. Verifying this locally isolates data-generation problems from downstream Wazuh collection or rule-matching problems.

### 4.5 Verify Wazuh-side Sysmon alerts

In **Wazuh → Threat Hunting → Events**, I used the following Dashboard search query (DQL):

```text
agent.id:"002" AND rule.groups:"sysmon"
```

The captured dashboard returned **3 matching alerts**.

![Wazuh Sysmon rule-group search with three hits](../screenshots/wazuh/wazuh-sysmon-group-alerts.webp)

**Figure 7. Ingestion-to-detection checkpoint.** At least some Sysmon-derived events were processed and generated Wazuh alerts. Search results are **rule-generated alerts**, not a complete record of every unalerted Sysmon event.

## 5. DET-001: Custom whoami.exe detection

### 5.1 Detection hypothesis

Execution of `whoami.exe` can indicate **System Owner/User Discovery**, an activity mapped to [MITRE ATT&CK T1033](https://attack.mitre.org/techniques/T1033/). Because administrators and scripts legitimately use this command, a single matching event is best treated as a triage signal, **not a high-confidence compromise finding**.

### 5.2 Rule creation

I created a new custom rules file through **Wazuh → Server management → Rules**:

```text
Filename: soc_windows_discovery_rules.xml
Rule ID:  100101
Level:    5
MITRE:    T1033
```

Rule source (also saved as [a standalone XML file](../detections/rules/soc_windows_discovery_rules.xml)):

```xml
<group name="windows,sysmon,soc_lab,">
  <rule id="100101" level="5">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\whoami\.exe$</field>
    <description>SOC LAB: Whoami process execution detected</description>
    <mitre>
      <id>T1033</id>
    </mitre>
  </rule>
</group>
```

**How it works:** The rule applies to decoded Sysmon Event 1 activity and checks whether the executable path ends in `\whoami.exe` (case-insensitive). A matched event produces a **level-5** alert. It does not evaluate parent process, signer reputation, command sequence or user intent.

### 5.3 Controlled test and observed result

A lab execution used:

```powershell
whoami.exe
```

In **Threat Hunting → Events**, I searched:

```text
rule.id:"100101"
```

The result was **2 hits**, displayed with **level 5**, on agent **`WIN-VF2KDBDPTVK`**.

![Rule 100101 firing in Wazuh Threat Hunting](../screenshots/detections/wazuh-custom-whoami-rule-two-hits.webp)

**Figure 8. Custom detection checkpoint.** Two alerts demonstrate that the rule loaded and fired. The saved screenshot does not expose the full alert JSON or parent-process lineage for both results, so those details are not invented here.

### 5.4 What a SOC analyst should investigate

For a real alert, inspect the **parent and ancestor process**, account context, image path, command line, logon activity, execution timing, adjacent discovery commands and whether the activity matches authorized administration. A noisy process-name-only detector requires contextual tuning before production use.

The full case study includes deployment, test interpretation and suggested tuning: **[DET-001: Whoami and MITRE T1033](../detections/windows-whoami-t1033.md)**.

## 6. Troubleshooting record

| Issue | Evidence / investigation | Resolution or current state |
|---|---|---|
| Initial Wazuh MSI download failed | DNS lookup failure, later TCP/443 failure despite resolution | Installation completed later; public HTTPS reliability was not proven fully fixed |
| pfSense WAN lost IPv4/default gateway | `em0` active without IPv4 and `netstat` lacked default route | Renewed DHCP lease; default route restored; external ping 4/4. [Firewall recovery](../pfsense/WAN-recovery.md) |
| Wazuh Agent GUI showed no imported authentication key | GUI displayed *Not Running* before enrollment | Agent connection ultimately established and manager dashboard showed ID `002` Active; no manual key-import procedure is claimed |
| Wrong Wazuh Manager address | `ossec.conf` showed `<address>0.0.0.0</address>` | Corrected to `192.168.50.20`, started service, validated Active status |
| Configuration edit returned Access denied | Notepad lacked elevated privileges | Opened editor as Administrator, saved corrected `ossec.conf` |
| `agent.id:002` returned alerts but Sysmon Event ID 1 search initially returned none | Threat Hunting searches generated alerts rather than guaranteed raw events | Confirmed local Sysmon EID 1, Wazuh log subscription, 3 Sysmon-group alerts and 2 custom-rule hits |

**Practical debugging pattern:** `service state → manager enrollment → channel subscription → local event generation → remote alert search → rule-specific verification`.

## 7. Detection evidence and screenshot checkpoints

Every completed major milestone has a corresponding screenshot captured during the actual lab. These are located in the shared repository `screenshots/` folder, rather than duplicated inside this module.

| Checkpoint | Image | Claim supported |
|---|---|---|
| Agent installed and running | [wazuh-service-running.webp](../screenshots/wazuh/wazuh-service-running.webp) | Windows Wazuh service was Running |
| Agent enrolled | [windows-agent-active.webp](../screenshots/wazuh/windows-agent-active.webp) | Agent 002 was Active on Wazuh Manager |
| Sysmon configured | [windows-sysmon-config.png](../screenshots/wazuh/windows-sysmon-config.png) | Operational event channel listed in ossec.conf |
| Sysmon collected | [sysmon-channel-collected.webp](../screenshots/wazuh/sysmon-channel-collected.webp) | Agent reports analyzing Sysmon channel |
| Sysmon generated | [sysmon-event-id-1-locally.webp](../screenshots/wazuh/sysmon-event-id-1-locally.webp) | Local Process Creation Event ID 1 exists |
| Sysmon alerts generated | [wazuh-sysmon-group-alerts.webp](../screenshots/wazuh/wazuh-sysmon-group-alerts.webp) | 3 Sysmon rule-group hits in Wazuh |
| Custom rule fired | [wazuh-custom-whoami-rule-two-hits.webp](../screenshots/detections/wazuh-custom-whoami-rule-two-hits.webp) | Rule 100101 triggered 2 level-5 alerts |

### Screenshot policy for future milestones

**Only after a meaningful configuration successfully passes validation**, capture a screenshot showing the key result with enough context to identify the product, the endpoint, the rule or event, and the outcome. Name it descriptively, add a one-sentence proof caption, and link it from the applicable chapter. Prefer a screenshot of a successful **alert** to a generic wizard or settings page when the claim is detection.

For public publishing, review all captures for credentials, personal information, customer information and unrelated desktop notifications. Use lab-only examples and redact anything sensitive.

## 8. XDR-style capabilities roadmap (not yet verified)

| Capability | Intended lab test | Required screenshot before marking complete | Status |
|---|---|---|---|
| **File Integrity Monitoring (FIM)** | Real-time create, modify and delete within `C:\SOC-Lab\Monitored` | Wazuh FIM event with exact path, then verify event action | **In progress: events received; action not yet inspected** |
| Vulnerability Detection | Review a verified vulnerable software finding from inventory | Finding details including package and vulnerability ID | **Planned** |
| Active Response | Controlled, reversible response tied to a high-signal lab rule | Trigger, response log and recovery test | **Planned** |
| Further process detections | Encoded PowerShell, suspicious service or persistence activity | Matching event details and rule ID | **Planned** |
| Wazuh → QRadar integration | Forward selected Wazuh alerts and validate SIEM parsing | QRadar event showing original Wazuh alert fields | **Planned** |

**Next hands-on experiment: Real-time FIM.** Create the local test directory, add it within the **existing** `<syscheck>` element, restart the agent, perform a controlled file change and verify an alert. The directory must exist before Wazuh starts monitoring it. Do not mark FIM complete until the alert evidence is captured.


### FIM progress, 11 December 2026: local test file creation verified

The existing Windows Agent `<syscheck>` configuration was extended with `realtime="yes"` for `C:\SOC-Lab\Monitored`. The agent service restarted and was verified as `Running`. PowerShell successfully created `C:\SOC-Lab\Monitored\test.txt` and confirmed its presence.

![FIM local test file successfully created](../screenshots/wazuh/wazuh-fim-test-file-created.webp)

**Evidence status:** Local file creation is verified independently of Wazuh. A later Wazuh FIM search also returned matching entries for the same path (below). This confirms Wazuh event ingestion, but does **not** yet establish the exact action (creation, modification or deletion) or corresponding rule ID until an event is expanded.


### FIM progress, 11 December 2026: matching Wazuh events received

The Wazuh File Integrity Monitoring events table returned **45 hits** across the selected search window, including **two visible entries** from agent `WIN-VF2KDBDPTVK` with `syscheck.path` equal to `c:\soc-lab\monitored\test.txt`. Other hits included monitored registry paths. This establishes that Wazuh is ingesting Syscheck events and displaying the expected test file; the screenshot does **not** show the `syscheck.event` action or rule ID.

![Wazuh FIM results showing two events for the monitored Windows test file](../screenshots/wazuh/wazuh-fim-test-file-events.webp)

**Figure: Wazuh file monitoring evidence.** The two visible test-file entries link the monitored endpoint to `C:\SOC-Lab\Monitored\test.txt`. **Next verification:** Expand one of these events and record `syscheck.event`, `rule.id`, `rule.description`, `agent.name`, and `syscheck.path`. Keep the initial creation evidence and this event-ingestion evidence as separate screenshots.

## 9. References

- [Wazuh: Windows agent enrollment](https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/enrollment-methods/via-agent-configuration/windows-endpoint.html)
- [Wazuh: Windows event-channel collection](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html)
- [Wazuh: Custom detection rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)
- [Wazuh: Rules XML syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)
- [Wazuh: File integrity monitoring](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/basic-settings.html)
- [MITRE ATT&CK T1033: System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/)

---

*Independent, non-production home lab. Results reflect the validated state captured on 10–11 December 2026; they are not claims of continuous operation, production-grade XDR protection, or an active security incident.*
