# Screenshot evidence catalog

All captures in this directory originate from screenshots sent during the actual home-lab build. Filenames are made descriptive; raw upload timestamp filenames were not retained here. The purpose is to show **what has actually been demonstrated**, not decorative screenshots.

## Network and SIEM

| Evidence | What it demonstrates |
|---|---|
| [pfSense gateway online](pfsense/pfsense-gateway-online.webp) | VMware NAT gateway `192.168.112.2` reported Online during setup |
| [pfSense LAN DHCP enabled](pfsense/pfsense-lan-dhcp-enabled.webp) | LAN DHCP enabled and configuration applied; final pool range remains unverified |
| [pfSense LAN allow policy](pfsense/pfsense-lan-allow-rules.webp) | Default IPv4/IPv6 allow policies in the initial lab |
| [pfSense automatic outbound NAT](pfsense/pfsense-automatic-outbound-nat.webp) | Automatic rules translated traffic from `192.168.50.0/24` to WAN |
| [pfSense → QRadar syslog](pfsense/pfsense-qradar-events.webp) | QRadar received and displayed firewall events |
| [pfSense WAN IPv4 missing (incident)](pfsense/pfsense-wan-no-ip-before-fix.png) | Live `em0` link active but no IPv4 before recovery |
| [pfSense WAN lease restored](pfsense/pfsense-wan-dhcp-restored.png) | WAN IPv4 was renewed by DHCP |
| [pfSense default route restored](pfsense/pfsense-default-route-restored.png) | Default route via VMware NAT gateway |
| [pfSense external ping](pfsense/pfsense-internet-ping-success.png) | Four successful ICMP replies |
| [Ubuntu → QRadar](qradar/ubuntu-aql-correct-mapping.webp) | Ubuntu log event associated with intended log source |
| [QRadar Windows events](windows-server-2016/qradar-windows-logs-parsed.webp) | WinCollect Windows event parsing |

## Windows and Wazuh

| Evidence | What it demonstrates |
|---|---|
| [WinCollect running](windows-server-2016/wincollect-agent-service-running.webp) | Windows WinCollect service state |
| [Sysmon locally](windows-server-2016/sysmon-event-viewer.webp) | Sysmon event-channel activity |
| [WinCollect Console error](windows-server-2016/wincollect-mmc-error.webp) | Known unresolved management console issue |
| [Wazuh Windows agent active](wazuh/windows-agent-active.webp) | Endpoint agent ID 002 connected |
| [Wazuh Agent service](wazuh/wazuh-service-running.webp) | Windows Wazuh service Running and test command |
| [Sysmon eventchannel XML](wazuh/windows-sysmon-config.png) | Sysmon channel configured in ossec.conf |
| [Sysmon local EID 1](wazuh/sysmon-event-id-1-locally.webp) | Windows Sysmon Process Create |
| [Wazuh agent log](wazuh/sysmon-channel-collected.webp) | Agent reports analyzing Sysmon channel |
| [Sysmon-group alerts](wazuh/wazuh-sysmon-group-alerts.webp) | Three Wazuh Sysmon-related alerts in a search |
| [Custom whoami rule](detections/wazuh-custom-whoami-rule-two-hits.webp) | Rule 100101 generated two level-5 alerts |

## Publishing checklist

- Use each picture alongside an explicit description of the test or observed state.
- Redact actual credentials, secret tokens, host personal files, and unrelated application notifications before public release.
- Keep original troubleshooting failures where they explain the engineering process, but don't confuse them with the current working state.
- Confirm screenshots do not include confidential employer/customer data.
- Treat timestamps and event counts as point-in-time observations, not live metrics.
- Don't claim actions like file blocking, endpoint isolation, or QRadar Sysmon ingestion without screenshots showing the result.

Previously documented Ubuntu, QRadar and Wazuh-VM setup screenshots are also retained in their respective folders. Those older captures reflect their date, not the current Wazuh state.


## Additional server chapter evidence (December 2026)

| Evidence | Validation purpose |
|---|---|
| [WinCollect configured channels](windows-server-2016/wincollect-logsource-channels-selected.webp) | Shows Windows Security/System/Application collection selected during setup; successful forwarding verified separately |
| [Ubuntu rsyslog syntax and configuration](ubuntu-server/ubuntu-rsyslog-config-validation.png) | Shows `60-qradar.conf`, the forwarding target and a successful `rsyslogd -N1` check |
| [Ubuntu raw event at QRadar](ubuntu-server/ubuntu-raw-event-in-qradar.webp) | Shows `linuxq` and a generated test message in QRadar raw payload |

## Wazuh FIM exercise, 11 December 2026

| Evidence | Validation purpose |
|---|---|
| [FIM test file created](wazuh/wazuh-fim-test-file-created.webp) | Windows PowerShell confirms `C:\SOC-Lab\Monitored\test.txt` was created and exists. This documents the endpoint-side test action; Wazuh event ingestion is documented separately below. |

| [Wazuh FIM events for test file](wazuh/wazuh-fim-test-file-events.webp) | Wazuh shows 45 Syscheck results, including two entries for `C:\SOC-Lab\Monitored\test.txt` from `WIN-VF2KDBDPTVK`. The action and rule details remain to be inspected. |
