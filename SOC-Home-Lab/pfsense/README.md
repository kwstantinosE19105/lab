# pfSense Firewall Engineering | VMware SOC Home Lab

**Project:** [SOC Engineering Home Lab](../README.md)  
**Platform:** pfSense Community Edition 2.9.2 (FreeBSD), VMware Workstation  
**Lab network:** `192.168.50.0/24`  
**Evidence period:** December 5–10, 2026  
**Implementation status:** Configured and validated; some configuration details still require a fresh audit.

> **Engineering outcome:** Deployed a dual-interface virtual firewall, provided LAN DHCP and outbound NAT for the training network, forwarded firewall logs into IBM QRadar, and diagnosed/recovered a real WAN DHCP/default-route failure. Critical results are supported by screenshots captured during the lab.

[← Back to project overview](../README.md) · [WAN outage case study](WAN-recovery.md) · [QRadar SIEM chapter](../qradar/README.md) · [Screenshot index](../screenshots/README.md)

---

## Table of contents

1. [Scope and learning objectives](#1-scope-and-learning-objectives)
2. [Architecture and IP addressing](#2-architecture-and-ip-addressing)
3. [VMware network design](#3-vmware-network-design)
4. [Firewall interface configuration](#4-firewall-interface-configuration)
5. [LAN DHCP](#5-lan-dhcp)
6. [Firewall rules and outbound NAT](#6-firewall-rules-and-outbound-nat)
7. [Syslog forwarding to QRadar](#7-syslog-forwarding-to-qradar)
8. [Incident: WAN connectivity loss and recovery](#8-incident-wan-connectivity-loss-and-recovery)
9. [Validation matrix](#9-validation-matrix)
10. [Security considerations and limitations](#10-security-considerations-and-limitations)
11. [Evidence index and screenshot policy](#11-evidence-index-and-screenshot-policy)
12. [Next engineering milestones](#12-next-engineering-milestones)

## 1. Scope and learning objectives

The firewall acts as the **default gateway and traffic-logging point** for the SOC lab. This exercise was designed to build practical familiarity with:

- Separating a VMware **host-only laboratory LAN** from an upstream **VMware NAT WAN**.
- Understanding how DHCP addressing, gateway reachability, firewall rules and outbound NAT fit together.
- Sending pfSense firewall telemetry to a SIEM and verifying parsed events.
- Diagnosing an outage from the endpoint toward the gateway, WAN interface, route table and external destination.
- Capturing evidence of **successful configuration and validation**, rather than simply taking installer screenshots.

**Important distinction:** This is a deliberately small, single-LAN lab. A dedicated WAN and LAN do not constitute enterprise microsegmentation. Devices on the same host-only subnet can communicate directly at Layer 2 without their traffic being routed through pfSense.

## 2. Architecture and IP addressing

### Logical topology

```mermaid
flowchart TB
    INET((Internet)) --> VMNAT[VMware NAT / VMnet8\n192.168.112.0/24]
    VMNAT -->|WAN em0 / DHCP| FW[pfSense CE 2.9.2\nsoc-firewall.home.arpa]
    FW -->|LAN em1\n192.168.50.1/24| VMHOST[VMware Host-only / VMnet1\n192.168.50.0/24]
    VMHOST --- QR[IBM QRadar CE 7.3.3\n192.168.50.10]
    VMHOST --- UB[Ubuntu Server / linuxq\n192.168.50.100]
    VMHOST --- WIN[Windows Server 2016\n192.168.50.102]
    VMHOST --- WZ[Wazuh Manager\n192.168.50.20]
    FW -->|Syslog / UDP 514| QR
    UB -->|rsyslog / UDP 514| QR
    WIN -->|WinCollect| QR
```

**Telemetry arrows** reflect observed functional integrations. Other connections are logical network membership, not claims that packet captures were taken for every hop. This diagram intentionally omits the Windows-to-Wazuh endpoint channel, documented in [the Wazuh chapter](../wazuh/README.md).

### Address plan

| Component | Interface / network | Observed value | Purpose |
|---|---|---|---|
| pfSense WAN | `em0` / VMnet8 | `192.168.112.128/24` via DHCP | Upstream VMware NAT |
| VMware NAT gateway | VMnet8 | `192.168.112.2` | Default IPv4 gateway for pfSense |
| VMware DHCP server | VMnet8 | `192.168.112.254` | Issued/renewed pfSense WAN lease |
| pfSense LAN | `em1` / VMnet1 | `192.168.50.1/24` | Lab gateway and LAN DHCP/DNS |
| Windows host-only adapter | VMnet1 | `192.168.50.2/24` (historical) | Host access to the lab |
| QRadar CE | VMnet1 | `192.168.50.10` | SIEM / event collector |
| Wazuh Manager | Lab LAN | `192.168.50.20` | Endpoint manager |
| Ubuntu Server (`linuxq`) | VMnet1 | `192.168.50.100` | Linux syslog source |
| Windows Server 2016 | VMnet1 | `192.168.50.102` | Windows endpoint / WinCollect |

**Addressing note:** These are historical lab values, not public internet addresses or a production addressing plan. WAN IP `192.168.112.128` is private and can change on DHCP renewal. The **WAN gateway** is `192.168.112.2`, while the **WAN DHCP server** that issued the lease is `192.168.112.254`. These are different devices/functions.

## 3. VMware network design

Two VMware networking types were used for distinct responsibilities:

| VMware network | Connection type | Role in this lab |
|---|---|---|
| **VMnet8** | NAT | Upstream path from pfSense to the host's network / internet |
| **VMnet1** | Host-only | Internal lab broadcast domain for QRadar, Windows, Ubuntu and pfSense LAN |

The pfSense VM has **two virtual NICs**: `em0` bound to VMware NAT and `em1` bound to the host-only network. VMware DHCP on VMnet1 was disabled during setup to avoid competing with pfSense's DHCP service; VMnet8 retains VMware's DHCP service for the WAN.

**Why this matters:** If a Windows endpoint is moved from Host-only to VMware NAT directly, it may bypass the intended pfSense gateway and alter log-source addresses. This would weaken the test's validity.

### Reproducibility checks

If recreating the lab, verify VM-to-network mappings using **VMware Workstation → Edit → Virtual Network Editor** and **VM → Settings → Network Adapter**. Use **Custom: VMnet1** for precision when the default Host-only network cannot be confirmed. Do not silently assume every VMware installation's default VMnet assignment is identical.

## 4. Firewall interface configuration

The deployed firewall uses:

```text
WAN  em0  IPv4 type DHCP         historically 192.168.112.128/24
LAN  em1  Static IPv4             192.168.50.1/24
```

The WAN address and default gateway were later revalidated independently through the shell after a connectivity outage. Relevant read-only commands:

```sh
ifconfig em0
ifconfig em1
netstat -rn -f inet
```

The critical check is not merely `status: active`. A working upstream route requires an actual WAN IPv4 address and a usable default gateway.

### Evidence checkpoint: gateway state

![pfSense gateway status showing 192.168.112.2 online](../screenshots/pfsense/pfsense-gateway-online.webp)

**Figure 1.** On December 5, **Status → Gateways** showed the `WAN_DHCP` gateway `192.168.112.2` as **Online**, with `0.0%` reported packet loss at that time. This is a successful gateway-monitoring checkpoint, not proof of perpetual uptime.

## 5. LAN DHCP

In **Services → DHCP Server → LAN**, the LAN DHCP service was enabled and changes were applied successfully.

![pfSense LAN DHCP service enabled and changes applied](../screenshots/pfsense/pfsense-lan-dhcp-enabled.webp)

**Figure 2.** pfSense confirmed that LAN DHCP was enabled and the configuration changes were applied. During testing, Ubuntu acquired `192.168.50.100`; Windows Server later held `192.168.50.102` and used `192.168.50.1` as gateway/DNS. Lease behavior was also checked at endpoint level using `ip a`/`ipconfig`.

> **Evidence boundary:** During setup, a candidate DHCP primary address pool such as `192.168.50.100–192.168.50.200` appeared in the interface. However, the **final committed pool was not conclusively reverified**, and a conflicting additional-pool setting was discussed. Do not publish a specific final range as fact until it is checked again on the current system.

This lab used the **ISC DHCP backend** at the time of capture. The pfSense UI displayed an end-of-life warning for ISC DHCP; backend migration is a separate future task, not a completed milestone.

## 6. Firewall rules and outbound NAT

### 6.1 LAN policy

In **Firewall → Rules → LAN**, the observed rule list included:

- An anti-lockout rule for access to the firewall's LAN management services.
- A **Default allow LAN to any** IPv4 rule sourced from LAN subnets.
- A separate default IPv6 allow rule.

![pfSense LAN allow and anti-lockout rules](../screenshots/pfsense/pfsense-lan-allow-rules.webp)

**Figure 3.** The LAN rules allowed internal clients to initiate outbound traffic. This is suitable for the *initial connectivity-focused phase* of a homelab, but permissive and **not a hardened production rule set**.

### 6.2 Outbound NAT

The **Firewall → NAT → Outbound** page showed **Automatic outbound NAT rule generation** selected. The generated WAN rules included source network `192.168.50.0/24` translated to the WAN address.

![pfSense automatic outbound NAT rules for 192.168.50.0/24](../screenshots/pfsense/pfsense-automatic-outbound-nat.webp)

**Figure 4.** The automatic NAT mapping demonstrates that outbound IPv4 traffic from the lab subnet has a translation rule when routed through pfSense. It does **not** by itself prove DNS, remote TCP/443, or every internet destination is reachable. These must be tested separately.

### 6.3 Operational interpretation

For traffic from Windows Server `192.168.50.102` to a public service, the intended route is:

```text
Windows 192.168.50.102
  → default gateway pfSense 192.168.50.1
  → LAN firewall rule
  → outbound NAT to pfSense WAN address
  → VMware NAT gateway 192.168.112.2
  → external destination
```

For **Windows → QRadar** (`192.168.50.102 → 192.168.50.10`), both endpoints share the same LAN; pfSense normally is **not** on that packet path. This distinction matters when correlating firewall and endpoint logs.

## 7. Syslog forwarding to QRadar

### 7.1 Objective and settings

The objective was to send pfSense firewall events to IBM QRadar for centralized investigation and basic traffic classification.

| Setting | Verified lab value |
|---|---|
| SIEM | IBM QRadar CE 7.3.3 |
| QRadar IP | `192.168.50.10` |
| Log source name | `pfSense-Firewall` |
| Source identifier | `192.168.50.1` |
| Transport | Syslog / **UDP 514** |
| QRadar DSM | **Universal DSM** used in this lab |
| Observed parsed categories | `Firewall Allow`, `Firewall Deny` |

The pfSense-side remote logging menu is **Status → System Logs → Settings**, where remote syslog is configured. The original operational evidence is the **QRadar event result**, not a currently captured final pfSense syslog-settings screen. See [Netgate's remote-logging documentation](https://docs.netgate.com/pfsense/en/latest/monitoring/logs/remote.html).

### 7.2 QRadar validation

![QRadar Log Activity with parsed pfSense Firewall Allow events](../screenshots/pfsense/pfsense-qradar-events.webp)

**Figure 5.** QRadar matched **874 firewall events** in one selected 24-hour historical search window, identified the log source as `pfSense-Firewall`, and displayed parsed `Firewall Allow` events with source and destination IP fields. The activity at that moment included **four deny events** noted in the investigation. Event volumes depend on time-range and active traffic; they are not a permanent baseline.

### 7.3 Reproducible AQL searches

**Count pfSense events by event name:**

```sql
SELECT
    QIDNAME(qid) AS Event_Name,
    COUNT(*) AS Event_Count
FROM events
WHERE LOGSOURCENAME(logsourceid) = 'pfSense-Firewall'
GROUP BY qid
ORDER BY Event_Count DESC
LAST 24 HOURS
```

**Review recently parsed events and addresses:**

```sql
SELECT
    DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS Event_Time,
    LOGSOURCENAME(logsourceid) AS Log_Source,
    QIDNAME(qid) AS Event_Name,
    sourceip AS Source_IP,
    destinationip AS Destination_IP
FROM events
WHERE LOGSOURCENAME(logsourceid) = 'pfSense-Firewall'
ORDER BY starttime DESC
LAST 1 HOURS
```

Use these as **saved examples**, not as evidence that a fresh query was run after December 10. AQL availability and field names should be verified against the installed QRadar build if the lab is upgraded.

### 7.4 SOC investigation workflow

1. Filter `pfSense-Firewall` events by the actual investigation window.
2. Separate allowed and denied flows; inspect source/destination IP, ports, protocol and event payload.
3. Determine whether the address is a lab endpoint, a gateway, or an external destination.
4. Compare corresponding Windows/Linux telemetry where available.
5. Record whether the event is expected traffic, a policy violation, or genuinely requires escalation.

**Important:** A `Firewall Allow` event alone does not establish a successful application connection or indicate compromise.

## 8. Incident: WAN connectivity loss and recovery

On **December 10, 2026**, an attempt to download a Wazuh agent on Windows Server 2016 failed. This led to a real troubleshooting exercise across the Windows host, pfSense, and VMware NAT.

### 8.1 Initial symptoms

- Windows failed to download `packages.wazuh.com` over HTTPS.
- DNS eventually resolved the hostname, but a TCP test to port `443` failed.
- Windows pinging `1.1.1.1` received **Destination host unreachable** from pfSense `192.168.50.1`.
- pfSense pinging `1.1.1.1` returned **No route to host**.
- `netstat -rn -f inet` had **no default route and no WAN subnet route**.
- `ifconfig em0` showed `status: active`, but **no IPv4 `inet` address**.

![pfSense WAN interface with link active but no IPv4 address](../screenshots/pfsense/pfsense-wan-no-ip-before-fix.png)

**Figure 6. Diagnostic evidence.** The virtual link was up, but the WAN interface had no usable IPv4 lease. This explains the missing WAN route and failed egress more directly than the initial Windows DNS message.

### 8.2 Root cause and recovery

**Observed failure mode:** pfSense had lost its WAN DHCP lease / IPv4 state, leaving it without a default route. The evidence supports a lease-and-route outage; it does not establish *why* the lease was lost.

The successful repair was performed from **pfSense console → 8) Shell**:

```sh
dhclient em0
ifconfig em0
netstat -rn -f inet
ping -c 4 1.1.1.1
```

The FreeBSD `dhclient` implementation in this build rejected `-v`, so the working command was **`dhclient em0`**.

**DHCP response and restored WAN address:**

```text
DHCPOFFER from 192.168.112.254
DHCPACK from 192.168.112.254
bound to 192.168.112.128
```

![WAN DHCP lease reacquired](../screenshots/pfsense/pfsense-wan-dhcp-restored.png)

**Figure 7. Successful DHCP recovery.** The WAN renewed its address from VMware's DHCP server, and `ifconfig em0` then showed `inet 192.168.112.128` on an active interface.

**Restored default route:**

```text
default    192.168.112.2    UGS    em0
```

![Default route restored on pfSense](../screenshots/pfsense/pfsense-default-route-restored.png)

**Figure 8. Routing validation.** The default IPv4 route again pointed through the VMware NAT gateway `192.168.112.2` on `em0`.

**End-to-end external reachability test:**

```text
4 packets transmitted, 4 packets received, 0.0% packet loss
```

![Four successful ping replies to 1.1.1.1](../screenshots/pfsense/pfsense-internet-ping-success.png)

**Figure 9. External connectivity restored for the firewall.** pfSense successfully reached `1.1.1.1` using ICMP. This test proves pfSense network egress to that IP at that moment, **not** that the Windows VM's HTTPS download problem was fully resolved. The Windows Wazuh installer was subsequently handled through other steps documented in [Wazuh](../wazuh/README.md).

For the fuller incident write-up, see **[WAN-recovery.md](WAN-recovery.md)**.

### 8.3 Practical lesson

A healthy Ethernet carrier does not guarantee a usable WAN: verify **DHCP lease → interface IPv4 → route table → gateway → destination-specific transport**. Equally, a working DNS lookup or ICMP ping does not guarantee TCP/443 connectivity.

## 9. Validation matrix

| Milestone | Test / observable evidence | Result |
|---|---|---|
| Two-NIC architecture | VMware NAT WAN + host-only LAN / pfSense interface records | **Configured** |
| pfSense LAN addressing | `em1` at `192.168.50.1/24` | **Verified historically** |
| LAN DHCP | DHCP enabled with success banner; Ubuntu obtained `192.168.50.100` | **Verified**; final pool range pending |
| LAN firewall rule | pfSense LAN rules page | **Verified historically** |
| Outbound NAT | Automatic mode and WAN rules for `192.168.50.0/24` | **Verified historically** |
| QRadar firewall ingestion | 874-event AQL result, parsed firewall events | **Verified** |
| WAN recovery | DHCPACK and restored IPv4 address | **Verified** |
| Default gateway | `default → 192.168.112.2 → em0` | **Verified** |
| Firewall external reachability | `ping -c 4 1.1.1.1` | **4/4 replies** |
| Windows external HTTPS after recovery | Previously failed TCP/443 test | **Not verified as fixed** |
| Permanent resilient WAN DHCP recovery | No automatic long-term recovery test | **Not tested** |
| WAN-to-LAN blocking / segmentation enforcement | No dedicated test captured | **Not validated** |

## 10. Security considerations and limitations

- **Initial allow-all LAN rule:** Useful for onboarding, but not a restrictive final policy. Future work should explicitly define allowed destinations/services and test denies.
- **Single broadcast domain:** Host-only VMnet1 provides separation from the physical network, but not traffic isolation *between* LAN-connected lab VMs.
- **Syslog transport:** UDP/514 has no transport-layer encryption or built-in reliable delivery in this setup. Keep traffic within the controlled lab and document gaps when discussing production use.
- **Nested NAT:** pfSense translates lab clients to its private VMware-NAT WAN address; VMware performs upstream NAT. Do not call pfSense's `192.168.112.128` a public IP.
- **Availability:** When pfSense is powered off, LAN-to-LAN communications may continue while gateway-based internet egress and DHCP renewal may stop.
- **Credentials and publication:** Do not publish live passwords, management tokens, private keys, or whole configuration backups containing secrets. These screenshots show lab-only private IP addresses.
- **Fault diagnosis:** An ARP warning seen at the console did not by itself establish the cause of the WAN outage; the missing `inet` address and routes were decisive observations.

## 11. Evidence index and screenshot policy

The screenshots are **actual captured lab evidence** and reside in `../screenshots/pfsense/`. Figures are arranged around **working configurations and successful validation checkpoints**; Figure 6 is the one failure-state capture retained to explain the recovery.

| Figure | Screenshot | What it proves |
|---|---|---|
| 1 | [pfsense-gateway-online.webp](../screenshots/pfsense/pfsense-gateway-online.webp) | VMware NAT gateway was online in the pfSense UI |
| 2 | [pfsense-lan-dhcp-enabled.webp](../screenshots/pfsense/pfsense-lan-dhcp-enabled.webp) | LAN DHCP enabled and configuration applied |
| 3 | [pfsense-lan-allow-rules.webp](../screenshots/pfsense/pfsense-lan-allow-rules.webp) | Default LAN IPv4/IPv6 rules at this stage |
| 4 | [pfsense-automatic-outbound-nat.webp](../screenshots/pfsense/pfsense-automatic-outbound-nat.webp) | Automatic outbound NAT and subnet mapping |
| 5 | [pfsense-qradar-events.webp](../screenshots/pfsense/pfsense-qradar-events.webp) | QRadar parsed pfSense firewall events |
| 6 | [pfsense-wan-no-ip-before-fix.png](../screenshots/pfsense/pfsense-wan-no-ip-before-fix.png) | Diagnostic failure: no WAN IPv4 address |
| 7 | [pfsense-wan-dhcp-restored.png](../screenshots/pfsense/pfsense-wan-dhcp-restored.png) | WAN address restored by DHCP |
| 8 | [pfsense-default-route-restored.png](../screenshots/pfsense/pfsense-default-route-restored.png) | IPv4 default route restored |
| 9 | [pfsense-internet-ping-success.png](../screenshots/pfsense/pfsense-internet-ping-success.png) | External ICMP reachability verified |

### Rule for future screenshot checkpoints

After any **important, successfully verified** change, capture **one useful screenshot** showing the result (and supporting context), save it with a descriptive filename, and place it in `screenshots/pfsense/`. Record **what it proves** directly under the figure. Prefer a validated outcome over an installer or an uncommitted settings screen. If a failure is important to the incident analysis, keep a clearly labelled **before** image and pair it with the successful **after** evidence.

**Still worth capturing later:** a fresh applied DHCP scope with exact range, current remote-syslog destination/categories, a tested deny policy, and a sample firewall-deny investigation with correlated endpoint telemetry.

## 12. Next engineering milestones

- [ ] Recheck and document the **final LAN DHCP pool** and reservations; capture the applied configuration.
- [ ] Review the pfSense ISC DHCP end-of-life message and plan a supported backend transition.
- [ ] Verify and capture **current remote syslog settings**, then reproduce an identifiable firewall event in QRadar.
- [ ] Replace the broad LAN allow rule with a **planned, tested least-privilege lab policy** only after documenting dependencies.
- [ ] Produce a short **deny-event triage case study** with timestamps, IPs, ports, raw payload and conclusion.
- [ ] Validate WAN DHCP renewal stability after normal VM suspend/restart cycles.
- [ ] Separately investigate Windows VM outbound **TCP/443** (the firewall ICMP repair was not an HTTPS validation).

## References

- [Netgate: Remote Logging with Syslog](https://docs.netgate.com/pfsense/en/latest/monitoring/logs/remote.html)
- [Netgate: Interface Configuration](https://docs.netgate.com/pfsense/en/latest/interfaces/configure.html)
- [Netgate: Outbound NAT](https://docs.netgate.com/pfsense/en/latest/nat/outbound.html)
- [Netgate: Viewing the Firewall Log](https://docs.netgate.com/pfsense/en/latest/monitoring/logs/firewall.html)
- [Netgate: Troubleshooting Network Connectivity](https://docs.netgate.com/pfsense/en/latest/troubleshooting/connectivity.html)

---

*This chapter records a bounded educational exercise. All screenshots and event counts correspond to specific historical test moments, not continuous production monitoring.*
