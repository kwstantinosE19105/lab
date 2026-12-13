# Change log and evidence

## 2026-12-10

- Expanded pfSense GitHub documentation with WAN/LAN topology, historical DHCP and firewall/NAT screenshots, QRadar syslog validation, and an evidence-backed WAN outage/recovery case study.
- Added five existing screenshots to the pfSense evidence folder and catalog; nine figures in the firewall chapter now link to real files.

- Confirmed Wazuh 4.14.11 Windows Server 2016 agent ID 002 is Active; actual hostname `WIN-VF2KDBDPTVK`.
- Installed Windows Wazuh Agent after network connectivity and installer acquisition troubles.
- Corrected agent manager address in `ossec.conf` from `0.0.0.0` to `192.168.50.20`.
- Enabled Windows Sysmon channel using `eventchannel` localfile configuration.
- Verified local Sysmon Event ID 1, and Wazuh agent message indicating analysis of the Sysmon Operational channel.
- Observed three Sysmon-group alerts for agent 002 in Wazuh Threat Hunting.
- Created custom Wazuh rule ID 100101 for `whoami.exe` (`T1033`, level 5); observed two matching alerts.
- Diagnosed pfSense WAN missing IPv4/DHCP route and recovered lease and gateway; verified 4/4 ping responses to 1.1.1.1.
- Created GitHub-ready documentation case studies with selected evidence screenshots.
- **Not completed:** Wazuh FIM, vulnerability detection validation, Active Response, Wazuh-to-QRadar integration, and WinCollect Sysmon forwarding to QRadar.

## 2026-12-09

- Configured WinCollect 7.3.1 standalone, Windows Security/Application/System collection and QRadar log-source mapping.
- Confirmed Windows logs in QRadar from 192.168.50.102.
- Installed Sysmon locally and confirmed Sysmon events.
- Investigated WinCollect Configuration Console MMC snap-in failure. Not resolved.

## Through 2026-12-07

- Created QRadar CE / pfSense / Ubuntu rsyslog networked SOC lab on VMnet1.
- Validated firewall and Linux syslog in QRadar via AQL.
- Earlier screenshots and project notes in the repository document these phases.

## 10 December 2026: Windows and Ubuntu server chapters expanded

- Replaced short server notes with complete Windows Server 2016 and Ubuntu Server implementation READMEs.
- Added three previously captured source screenshots for WinCollect channel setup and rsyslog validation/QRadar payload evidence.
- Added separate validation matrices, troubleshooting analysis, reproduced commands and future screenshot checkpoints.
- Clarified that QRadar Sysmon ingestion, Linux Wazuh live status and WinCollect MMC Console repair remain unverified.
