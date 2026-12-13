# Windows Server 2016: Wazuh agent 4.14.11 + Sysmon

## Objective

Provide telemetry from a Windows lab server to Wazuh using its endpoint agent, including Sysmon process creation events. Demonstrate enrollment, local event collection and alert generation.

## Environment and flow

`Windows Server 2016 (192.168.50.102)` → `Wazuh Agent 4.14.11` → `Wazuh Manager (192.168.50.20)` → Wazuh rules → Threat Hunting.

The agent enrolled as `WIN-VF2KDBDPTVK` with ID `002`. Its Wazuh service is named `WazuhSvc`.

## Installation issues resolved

Initially the Windows Server could resolve `packages.wazuh.com` but TCP/443 connection failed. pfSense itself had lost its WAN lease and default route; this was recovered separately. The agent installed later, but the GUI initially showed no imported authentication key and its generated configuration contained `<address>0.0.0.0</address>`. After changing the manager address, starting the agent and refreshing the dashboard, agent `002` became **Active**.

> A service being Running alone is not proof of registration. The Active dashboard evidence below closes that validation gap.

![Agent active in Wazuh](../screenshots/wazuh/windows-agent-active.webp)

## Windows Agent configuration

The file edited on Windows Server 2016:

```text
C:\Program Files (x86)\ossec-agent\ossec.conf
```

Configured manager connection (excerpt, other options intentionally omitted):

```xml
<client>
  <server>
    <address>192.168.50.20</address>
    <port>1514</port>
    <protocol>tcp</protocol>
  </server>
</client>
```

Wazuh Agent Windows service was restarted and validated:

```powershell
Restart-Service WazuhSvc
Get-Service WazuhSvc
```

Observed: `Running WazuhSvc`.

![Wazuh service running and whoami test](../screenshots/wazuh/wazuh-service-running.webp)

## Enable Sysmon event channel

Added **within** the existing `<ossec_config>` root of `ossec.conf`, without replacing the existing Security, System or Application collection definitions:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

![Configured Sysmon eventchannel](../screenshots/wazuh/windows-sysmon-config.png)

The log file `C:\Program Files (x86)\ossec-agent\ossec.log` confirmed:

```text
wazuh-agent: INFO: (1951): Analyzing event log: 'Microsoft-Windows-Sysmon/Operational'.
```

![Agent log confirmation](../screenshots/wazuh/sysmon-channel-collected.webp)

## Validate Sysmon process creation

On the Windows endpoint, in PowerShell:

```powershell
Start-Process cmd.exe -ArgumentList '/c whoami'
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1
} -MaxEvents 5 | Select-Object TimeCreated, Id, Message
```

Observed: Event ID 1 on the Windows endpoint.

![Sysmon EID 1 events](../screenshots/wazuh/sysmon-event-id-1-locally.webp)

Then Wazuh Threat Hunting search:

```text
agent.id:"002" AND rule.groups:"sysmon"
```

Observed: three matching alerts in the selected historical search. This establishes that at least some Sysmon events became Wazuh alerts, but does **not** show that every Sysmon event is indexed as an alert.

![Sysmon-group alerts](../screenshots/wazuh/wazuh-sysmon-group-alerts.webp)

## Next

Create and validate File Integrity Monitoring on a test directory, then vulnerability detection and controlled Active Response. Treat each as pending until supported by configuration and alert evidence.
