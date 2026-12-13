# Detection Engineering Lab

The repository contains observed and validated detection use cases, with real screenshots. A rule is marked **validated** only when a controlled test generates a visible alert.

| Detection | Rule | MITRE ATT&CK | Status |
|---|---|---|---|
| Whoami account discovery using Sysmon Process Creation | `100101` | T1033 | **Validated:** 2 alerts observed |
| PowerShell encoded command | TBD | T1059.001 | Planned, not implemented |
| File integrity test | TBD | Depends on behavior | Planned, not implemented |
| Wazuh Active Response | TBD | Depends on response | Planned, not implemented |

**Case study:** [Windows whoami / System Owner-User Discovery](windows-whoami-t1033.md)

**Rule file:** [`soc_windows_discovery_rules.xml`](rules/soc_windows_discovery_rules.xml)
