# Windows Server 2016 | Endpoint Telemetry, WinCollect, Sysmon and Wazuh

> **SOC Engineering Home Lab** · Windows server engineering and observability · **Last verified:** 10 December 2026  
> **Operating system:** Microsoft Windows Server 2016 Datacenter (10.0.14393)  
> **Status:** Windows Event Logs → QRadar, Sysmon locally, and Sysmon → Wazuh **verified**. Sysmon → QRadar **not yet validated**.

[← Project overview](../README.md) · [Ubuntu Server](../ubuntu-server/README.md) · [Wazuh XDR](../wazuh/README.md) · [QRadar SIEM](../qradar/README.md) · [Screenshot catalog](../screenshots/README.md)

## Executive summary

I deployed a Windows Server 2016 virtual machine to create a controllable endpoint for Windows administration, log-source onboarding, Sysmon telemetry, and detection engineering. The endpoint sends conventional Windows event logs into IBM QRadar through **WinCollect** and participates in a separate **Wazuh** monitoring pipeline that analyzes **Sysmon** events.

**Most important validated outcome:** A Sysmon Event ID 1 was generated on the endpoint, the Windows Wazuh agent reported monitoring the Sysmon channel, and Wazuh custom detection **`100101`** subsequently generated **two level-5 alerts** for the test use case.

![Two Wazuh custom detection alerts from Windows Server 2016](../screenshots/detections/wazuh-custom-whoami-rule-two-hits.webp)

*Figure 1. End-to-end detection result. Two hits confirm the Wazuh custom rule fired for the Windows agent; this is not evidence that the activity was malicious.*

## 1. Architecture and server inventory

| Attribute | Lab observation |
|---|---|
| VM name | `Windows Server 2016` |
| OS | Windows Server 2016 Datacenter |
| Network | VMware Host-only / VMnet1, `192.168.50.0/24` |
| IPv4 address | `192.168.50.102` (DHCP-observed) |
| Subnet / gateway | `/24`; pfSense `192.168.50.1` |
| DNS | pfSense `192.168.50.1` (observed) |
| Windows hostname | `WIN-VF2KDBDPTVK` (Wazuh agent identity) |
| QRadar collector | `192.168.50.10` |
| Wazuh Manager | `192.168.50.20` |
| Memory shown in VMware | Approximately 2.9 GB assigned |
| WinCollect | `7.3.1.28`, standalone |
| Sysmon | Sysmon64, **v15.22** shown during installation |
| Wazuh agent | `4.14.11`, agent ID **`002`**, status **Active** at verification |

```mermaid
flowchart LR
    VM["Windows Server 2016<br/>192.168.50.102"]
    VM -->|Windows Security / System / Application| WC[WinCollect 7.3.1.28]
    WC -->|Windows event stream| QR["QRadar CE<br/>192.168.50.10"]
    VM --> SM["Sysmon<br/>Operational channel"]
    SM --> WA[Wazuh Agent 002]
    WA -->|TCP 1514 in agent config| WM["Wazuh Manager<br/>192.168.50.20"]
    WM --> R["Rule 100101<br/>2 observed hits"]
```

**Boundary:** These are two independently verified telemetry paths. The diagram does **not** show Sysmon feeding QRadar via WinCollect because that configuration remained unfinished.

## 2. Windows Server network setup

The Windows VM was attached to the VMware **Host-only** network. pfSense provided routing and DNS via `192.168.50.1`; Windows obtained `192.168.50.102`.

Commands useful for reproducing the verification:

```powershell
ipconfig /all
Test-NetConnection 192.168.50.10 -Port 443
Test-NetConnection 192.168.50.20 -Port 1514
Test-NetConnection 192.168.50.20 -Port 1515
nslookup packages.wazuh.com
```

The `Test-NetConnection` examples are **future/repeatable tests**, not claims that all four TCP probes previously succeeded. We separately observed that `packages.wazuh.com` resolved in DNS while **TCP/443 failed** from the Windows VM at one point. Restoration of pfSense WAN access did not, by itself, prove this specific HTTPS failure was permanently fixed.

**Checkpoint:** Record an `ipconfig /all` screenshot on the next networking audit if a current proof of gateway/DNS configuration is needed. Historical endpoint IP and Wazuh agent identity are already supported by the screenshots in this chapter.

## 3. Configure Windows Event Log forwarding with WinCollect

### 3.1 Standalone agent and selected Windows channels

Installed the **WinCollect standalone agent**, then used the installer’s **Create Log Source** workflow to select:

- **Security**: authentication and security audit events.
- **System**: Windows services and operating-system events.
- **Application**: application-generated Windows events.

The installation dialog recorded `Windows-Server-2016` as the friendly source name and `192.168.50.102` as the identifier. The source appeared inside QRadar under the normalized name **`WindowsAuthServer @ 192.168.50.102`**.

![WinCollect Windows Event Log channels and source identifier selected](../screenshots/windows-server-2016/wincollect-logsource-channels-selected.webp)

*Figure 2. Historical installer configuration: Security, System and Application collection enabled. **This screenshot is setup evidence; successful event ingestion is validated separately below.***

### 3.2 Confirm the collector service

On Windows Server, I checked the `WinCollect` Windows service using Services (`services.msc`) and observed **Running / Automatic**.

![WinCollect service running in Windows Services](../screenshots/windows-server-2016/wincollect-agent-service-running.webp)

*Figure 3. The WinCollect service is running. A running service alone does not demonstrate that events reach the SIEM.*

### 3.3 Verify ingestion in QRadar

In **QRadar → Log Activity**, Windows events appeared as `WindowsAuthServer @ 192.168.50.102`, including:

- Successful Windows logons / security audits.
- Windows service entered the running state.
- Windows service entered the stopped state.
- Application and system information messages.

![QRadar parsed Windows Event Log messages from the endpoint](../screenshots/windows-server-2016/qradar-windows-logs-parsed.webp)

*Figure 4. **Successful validation checkpoint:** QRadar associated incoming events with the Windows log source and parsed readable Windows event names.*

**Reproducible AQL query:**

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS Event_Time,
       LOGSOURCENAME(logsourceid) AS Log_Source,
       QIDNAME(qid) AS Event_Name,
       UTF8(payload) AS Raw_Log
FROM events
WHERE LOGSOURCENAME(logsourceid) ILIKE '%WindowsAuthServer%'
LAST 15 MINUTES
```

**Interpretation:** Parsed and current Windows events demonstrate a working Windows Event Log integration. They do **not** establish that the WinCollect agent is currently collecting the additional Sysmon event channel.

## 4. Install and validate Microsoft Sysmon

### 4.1 Installation

Sysmon was extracted to the Windows Server desktop, and the 64-bit executable was installed from an **elevated** command prompt. A first installation attempt without Administrator privileges failed, after which installation was performed successfully.

```cmd
cd /d "%USERPROFILE%\Desktop"
Sysmon64.exe -accepteula -i
```

Sysmon is a Windows service/driver that records enhanced event telemetry; its local channel is:

```text
Microsoft-Windows-Sysmon/Operational
```

### 4.2 Service verification

```cmd
sc query Sysmon64
```

The recorded result included `STATE : 4 RUNNING`.

![Sysmon64 service state RUNNING](../screenshots/windows-server-2016/sysmon-service-running.webp)

*Figure 5. **Successful validation checkpoint:** Sysmon64 was installed as a Windows service and reported `RUNNING`.*

### 4.3 Event Viewer verification

Opened **Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational**. Process activity was visible, including Event ID **1** (Process Create) and Event ID **5** (Process Terminate).

![Windows Event Viewer displaying the Sysmon Operational channel](../screenshots/windows-server-2016/sysmon-event-viewer.webp)

*Figure 6. **Successful validation checkpoint:** The Sysmon Operational channel contained recorded events.*

### 4.4 Controlled process creation test

Later, after enabling Wazuh collection of the Sysmon channel, executed:

```powershell
Start-Process cmd.exe -ArgumentList '/c whoami'

Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1
} -MaxEvents 5 | Select-Object TimeCreated, Id, Message
```

The local query returned several **Sysmon Event ID 1** Process Create records.

![Recent local Sysmon Event ID 1 records](../screenshots/wazuh/sysmon-event-id-1-locally.webp)

*Figure 7. **Successful validation checkpoint:** A controlled process launch produced local process-creation telemetry. This is separate from verifying Wazuh or QRadar ingestion.*

## 5. Enroll the Windows endpoint in Wazuh

### 5.1 Installation and configuration issue

Installed the Windows agent `4.14.11`. The first connectivity attempts encountered DNS resolution problems, then TCP/443 connection failures while downloading the MSI. The agent was eventually installed, but initially had this invalid manager address in:

`C:\Program Files (x86)\ossec-agent\ossec.conf`

```xml
<client>
  <server>
    <address>0.0.0.0</address>
    <port>1514</port>
    <protocol>tcp</protocol>
  </server>
</client>
```

I corrected **only** the address to `192.168.50.20` and saved the XML with elevated editor privileges. The unmodified connection properties were TCP port `1514` and automatic restart enabled.

### 5.2 Verify Windows Wazuh service and enrollment

```powershell
Start-Service WazuhSvc
Get-Service WazuhSvc
```

The Windows service showed **Running**.

![WazuhSvc Running in PowerShell](../screenshots/wazuh/wazuh-service-running.webp)

*Figure 8. Local Wazuh service Running. This proves service health, not remote enrollment by itself.*

In **Wazuh Dashboard → Endpoints**, the Windows Server appeared as **agent `002`**, **name `WIN-VF2KDBDPTVK`**, group `default`, operating system Windows Server 2016 Datacenter, **Active**.

![Wazuh agent 002 Active](../screenshots/wazuh/windows-agent-active.webp)

*Figure 9. **Successful validation checkpoint:** Remote enrollment/communication completed; Windows agent `002` displayed Active.*

**Observed naming difference:** The desired friendly name was `Windows-Server-2016`, but the actual enrolled identity was its Windows hostname, `WIN-VF2KDBDPTVK`. The repository uses the confirmed identity.

## 6. Collect Sysmon with Wazuh and validate a custom detection

### 6.1 Event channel configuration

The existing Windows agent `ossec.conf` already contained `<localfile>` entries for ordinary Windows event channels. Added the following **additional** section while retaining the other entries:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

![Sysmon channel configured inside Wazuh ossec.conf](../screenshots/wazuh/windows-sysmon-config.png)

*Figure 10. Historical configuration evidence. A valid XML block defines the channel to be monitored.*

Restarted Wazuh using:

```powershell
Restart-Service WazuhSvc
Get-Service WazuhSvc
```

The agent log contained:

```text
wazuh-agent: INFO: (1951): Analyzing event log: 'Microsoft-Windows-Sysmon/Operational'.
```

![Wazuh agent log identifies the Sysmon Operational channel](../screenshots/wazuh/sysmon-channel-collected.webp)

*Figure 11. **Successful validation checkpoint:** Wazuh Agent confirmed it was analyzing the Sysmon Operational channel. This alone does not prove that every Sysmon event produces an alert.*

### 6.2 Verify Sysmon-related alerts

A Wazuh Threat Hunting search for:

```text
agent.id:"002" AND rule.groups:"sysmon"
```

returned **3 hits** during the captured search period.

![Wazuh Sysmon-group alert search](../screenshots/wazuh/wazuh-sysmon-group-alerts.webp)

*Figure 12. **Successful validation checkpoint:** Sysmon-related rule alerts were generated for the monitored Windows endpoint.*

### 6.3 Write and validate the first custom detection

Created a custom Wazuh XML detection for `whoami.exe` process creation:

```xml
<group name="windows,sysmon,soc_lab,">
  <rule id="100101" level="5">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\whoami\.exe$</field>
    <description>SOC LAB: Whoami process execution detected</description>
    <mitre><id>T1033</id></mitre>
  </rule>
</group>
```

- **MITRE ATT&CK:** [T1033, System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/).
- **Rule level:** 5 (lab severity classification).
- **Lab result:** `rule.id:"100101"` search returned **2 level-5 hits**.

![Rule 100101 successful detection in Wazuh Threat Hunting](../screenshots/detections/wazuh-custom-whoami-rule-two-hits.webp)

*Figure 13. **Successful validation checkpoint:** Custom detection logic generated alerts. A normal `whoami.exe` execution is not inherently malicious; investigate parent process, account and command context before assigning severity in a real environment.*

Full use-case notes: [Detection DET-001](../detections/windows-whoami-t1033.md) · [Rule XML](../detections/rules/soc_windows_discovery_rules.xml).

## 7. Troubleshooting and engineering lessons

| Symptom | Evidence and investigation | Outcome |
|---|---|---|
| Sysmon first installation failed | Command prompt reported Administrator privileges were required | Installed Sysmon in elevated context; verified `Sysmon64` running |
| WinCollect standalone patch installer refused first run | WinCollect Agent was not yet installed | Installed agent first, then installed Console and patch components |
| WinCollect Configuration Console: `MMC could not create the snap-in` | Verified .NET 3.5 installed, tested MMC 32-bit, inspected registry and console log | **Unresolved management console issue**; underlying WinCollect collection still worked |
| Windows HTTPS download failed | DNS eventually resolved `packages.wazuh.com`, but TCP/443 test returned `False` | MSI subsequently installed via lab workflow; not claiming universal HTTPS egress fixed |
| Wazuh Agent not connected | `ossec.conf` showed invalid `0.0.0.0` manager address | Changed to `192.168.50.20`, started service, remote agent Active |
| Sysmon alert search initially empty | Local event production and Wazuh alerting are different stages | Later Sysmon-group search returned 3 alerts; custom rule generated 2 hits |

![WinCollect Configuration Console MMC snap-in failure](../screenshots/windows-server-2016/wincollect-mmc-error.webp)

*Figure 14. Troubleshooting evidence: the management console remains problematic. This is explicitly **not** presented as a completed fix.*

## 8. Verification matrix

| Layer | Validation evidence | Status |
|---|---|---|
| VM network | Windows DHCP IP and gateway observed | **Verified historically** |
| WinCollect agent | Windows Services shows running | **Verified** |
| Windows Security / System / Application → QRadar | Normalized `WindowsAuthServer` messages received | **Verified** |
| Sysmon installation | `sc query Sysmon64` running | **Verified** |
| Local Sysmon Process Creation | Sysmon Event ID 1 visible | **Verified** |
| Wazuh Windows agent | Agent `002` status Active | **Verified** |
| Wazuh reads Sysmon channel | Agent log `Analyzing event log` | **Verified** |
| Wazuh Sysmon alerting | 3 Sysmon-group hits | **Verified** |
| Wazuh custom rule | 2 level-5 hits, rule `100101` | **Verified** |
| Sysmon event forwarding through WinCollect to QRadar | No positive matching Sysmon event evidence | **Pending** |
| WinCollect Configuration Console repair | MMC snap-in still failing | **Unresolved** |
| Automatic file containment / endpoint isolation | No completed test recorded | **Not implemented** |

## 9. Screenshot checkpoints for the next milestone

Future screenshots are captured **only after successful validation**. For upcoming XDR work, record: (a) FIM alert with file path and action; (b) confirmed vulnerability result; (c) controlled Active Response action plus recovery; (d) a Sysmon event arriving in QRadar once WinCollect Sysmon collection is fixed. Include the query, endpoint, rule/event ID and observed outcome wherever practical.

**Security note:** Before public publication, review screenshots for personal account names, host paths, access tokens, keys, or third-party customer data. All evidence in this repository is historical and from the isolated home lab.
