# Wazuh XDR-like capability roadmap

This project is adding endpoint-centric detection and response to an existing SIEM lab. Wazuh provides several capabilities relevant to XDR architecture, but a working dashboard alone does not demonstrate all of them.

| Capability | Current stage | Acceptance criterion and screenshot to capture |
|---|---|---|
| Sysmon + process detection | **Working** | Local Sysmon EID 1, Wazuh channel analyzed, custom rule 100101 alert |
| File Integrity Monitoring (FIM) | **Partial success** | Directory monitored and matching Wazuh events visible. Verify `syscheck.event` for each creation/modification/deletion action, plus rule/time |
| Vulnerability detection | Planned | Endpoint inventory updated; capture specific CVE with package/version and why it applies |
| Active Response | Planned | Create low-risk lab-only response, prove invocation and rollback, avoid disruptive auto-blocking |
| Threat intelligence | Planned | Show enrichment or matched IOC on a controlled data source |
| Wazuh alert forwarding to QRadar | Planned | Confirm QRadar raw Wazuh alert payload, log-source attribution, and appropriate parsing |
| Hunting use cases and triage | In progress | Structured detections with MITRE techniques, benign explanations, and response playbooks |

## Next hands-on step

Open `C:\Program Files (x86)\ossec-agent\ossec.conf` in elevated Notepad and locate the existing `<syscheck>` block. Before editing, document its current directories and options. Add only a controlled lab test directory; retain default security monitoring settings. After saving and restarting the agent, validate create and modify events and capture the resulting alert evidence.

For this capability, plan screenshots of: (1) `syscheck` configuration, (2) harmless Windows file change, (3) matching Wazuh alert with agent + filename + rule details.

## FIM implementation evidence, 11 December 2026

- Local file creation: [`wazuh-fim-test-file-created.webp`](../screenshots/wazuh/wazuh-fim-test-file-created.webp)
- Wazuh Syscheck ingestion: [`wazuh-fim-test-file-events.webp`](../screenshots/wazuh/wazuh-fim-test-file-events.webp) (two matching path entries among 45 total hits).
- Remaining acceptance criterion: expanded event proves change type and rule ID; perform controlled modification/deletion tests separately.
