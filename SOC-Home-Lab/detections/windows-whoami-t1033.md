# DET-001 | Whoami process execution (Wazuh + Sysmon)

**Status:** Tested; two alerts observed · **Date:** 2026-12-10  
**MITRE ATT&CK:** T1033, System Owner/User Discovery · **Platform:** Windows Server 2016 + Sysmon + Wazuh 4.14.11

## Detection objective

Detect Sysmon Event ID 1 (Process Creation) when the executed image ends with `\whoami.exe`, regardless of case. This is a behavioral *discovery activity* signal, not independently proof of compromise.

## Prerequisites and environment

- Endpoint: `192.168.50.102`, Wazuh agent ID `002` (`WIN-VF2KDBDPTVK`).
- Local Sysmon service running and Event ID 1 confirmed.
- Wazuh Agent subscribed to `Microsoft-Windows-Sysmon/Operational`.
- Wazuh Manager `192.168.50.20` and Threat Hunting alerts accessible.

## Custom rule XML

Rule saved in Wazuh Rules UI as `soc_windows_discovery_rules.xml`. The corresponding repository source is [rules/soc_windows_discovery_rules.xml](rules/soc_windows_discovery_rules.xml).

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

**Rule logic:** The built-in Sysmon Event 1 group must match, and the `win.eventdata.image` field must end with the Windows executable filename. PCRE2 `\\` matches a literal backslash in the path. Custom rule 100101 is level 5 and mapped to ATT&CK T1033.

## Controlled execution

From PowerShell on the isolated Windows lab VM:

```powershell
whoami.exe
```

A previous Sysmon data-collection test used:

```powershell
Start-Process cmd.exe -ArgumentList '/c whoami'
```

The second command confirmed that local Sysmon Event ID 1 was emitted; the validated screenshot of rule 100101 separately shows two custom alerts. The screenshot does not expose complete event payload for both hits, so avoid attributing both to any one specific command invocation without inspecting raw fields.

## Search and evidence

Wazuh Dashboard → Threat Hunting → Events; filter:

```text
rule.id:"100101"
```

Observed **two hits** on the Windows agent, and the severity column displayed `5`:

![Two Wazuh alerts for rule 100101](../screenshots/detections/wazuh-custom-whoami-rule-two-hits.webp)

This supports the conclusion that the custom rule loaded and triggered. The individual alert JSON, exact executable command line, and full parent-process lineage were **not** captured in this evidence.

## SOC analyst interpretation

- **Potential malicious behavior:** Adversaries often query effective identity when enumerating an environment after obtaining execution.
- **Common benign behavior:** Administrators, inventory tools, automation, and login scripts may execute `whoami.exe` legitimately.
- **Triage next:** Inspect parent/ancestor process, user account, logon session, execution path, remote origin, command line, temporal proximity to suspicious tools, and concurrent authentication anomalies.
- **Production tuning:** Allowlist tightly understood service parent processes only when validated, consider sequence/context correlation rather than alerting on every `whoami.exe`, and evaluate alert volume before choosing severity.

## Reproducibility and next improvement

1. Verify Wazuh agent `002` is Active and Sysmon EID 1 exists locally.
2. Verify the rule is present and the manager has reloaded it.
3. Run a test command within the dedicated lab VM.
4. Query rule ID `100101`, inspect full alert JSON and screenshot matched fields.
5. Capture parent process and image path before claiming higher-fidelity behavior detection.

**Validation level achieved:** custom detection triggered, but not a full incident-response or malicious-execution test.
