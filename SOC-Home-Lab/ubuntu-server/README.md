# Ubuntu Server 24.04 | Linux Administration, Rsyslog and QRadar

> **SOC Engineering Home Lab** · Linux server engineering and SIEM onboarding  
> **OS:** Ubuntu Server 24.04 LTS (historical lab deployment)  
> **Status:** UDP syslog → QRadar and Linux log-source mapping **verified**. Linux-side Wazuh live monitoring **not verified in the final capture**.

[← Project overview](../README.md) · [Windows Server](../windows-server-2016/README.md) · [QRadar](../qradar/README.md) · [pfSense](../pfsense/README.md) · [Evidence index](../screenshots/README.md)

## Executive summary

I deployed Ubuntu Server as a Linux telemetry source within an isolated VMware SOC lab. The server uses **pfSense** for the default gateway and DHCP, and **rsyslog** to forward system events to **IBM QRadar CE**. Validation included an rsyslog syntax check, controlled `logger` events, examination of raw messages in QRadar and confirmation that a dedicated **Linux OS** log source was associated with the generated events.

**Most important validated outcome:** QRadar displayed Ubuntu-originated events under **`Ubuntu-SOC-Server`** and associated them with a Linux-normalized event name, rather than leaving them solely under a generic source.

![Ubuntu source correctly mapped in QRadar](../screenshots/qradar/ubuntu-aql-correct-mapping.webp)

*Figure 1. **Successful integration checkpoint:** QRadar query output shows `Ubuntu-SOC-Server` and a Linux event name on received Ubuntu data.*

## 1. Lab system inventory and topology

| Attribute | Lab observation |
|---|---|
| VM | Ubuntu Server 24.04.5 LTS |
| Hostname | `linuxq` |
| Local lab account | `socadmin` (not a credential) |
| Network interface | `ens33` |
| IP address | `192.168.50.100/24` (DHCP-observed) |
| Default gateway | `192.168.50.1` (pfSense LAN) |
| VMware network | VMnet1 / Host-only LAN `192.168.50.0/24` |
| QRadar collector | `192.168.50.10` |
| Log transport | Syslog via **UDP/514** |
| QRadar Linux log-source name | `Ubuntu-SOC-Server` |
| Source identifier | Final source mapping aligned to syslog hostname `linuxq` |

```mermaid
flowchart LR
    L["Ubuntu Server<br/>linuxq · 192.168.50.100"]
    L -->|rsyslog / UDP 514| Q["IBM QRadar CE<br/>192.168.50.10"]
    F["pfSense LAN<br/>192.168.50.1"] -. DHCP and gateway .-> L
```

Devices on this Host-only LAN can exchange same-subnet traffic directly. The pfSense gateway is used for off-subnet access and services, not necessarily every packet exchanged between Ubuntu and QRadar.

## 2. Ubuntu network administration and health checks

Basic checks used in the lab included determining the Linux interface address, confirming gateway access and testing external connectivity.

```bash
ip -4 addr show ens33
ip route
ping -c 4 192.168.50.1
ping -c 4 1.1.1.1
```

The observed Ubuntu interface address was `192.168.50.100/24`, and previous connectivity tests showed successful gateway and internet reachability. Addresses reflect the *historical lab session* and may change if DHCP settings change.

**Engineering lesson:** Linux can forward UDP syslog even when ICMP to the receiver is blocked. A failed ping by itself is not proof of log-collection failure.

## 3. Rsyslog configuration and validation

### 3.1 Forward all lab logs over UDP

Created:

`/etc/rsyslog.d/60-qradar.conf`

```bash
echo '*.* @192.168.50.10:514' | sudo tee /etc/rsyslog.d/60-qradar.conf
sudo cat /etc/rsyslog.d/60-qradar.conf
```

Expected file content:

```conf
*.* @192.168.50.10:514
```

In the legacy rsyslog forwarding syntax, a **single `@`** sends via **UDP**; a double `@@` selects TCP. `*.*` includes all facilities and severities, which was acceptable for generating varied home-lab telemetry, but is deliberately broad and may create unnecessary noise in larger deployments.

### 3.2 Validate configuration before applying it

```bash
sudo rsyslogd -N1
sudo systemctl restart rsyslog
sudo systemctl status rsyslog
```

The actual syntax-validation output concluded:

```text
rsyslogd: End of config validation run. Bye.
```

![Ubuntu forwarding rule, rsyslog validation and interface address](../screenshots/ubuntu-server/ubuntu-rsyslog-config-validation.png)

*Figure 2. **Successful configuration checkpoint:** The Ubuntu terminal shows the forwarding rule, successful `rsyslogd -N1` validation and interface address.*

### 3.3 Generate controlled test telemetry

```bash
logger -p user.notice 'SOC-LAB Ubuntu syslog onboarding test'
logger -p authpriv.notice 'SOC-LAB Ubuntu FINAL TEST'
```

These events are harmless lab-generated messages, not production incidents. The purpose was to prove transport, receipt and source mapping.

![QRadar raw payload identifies linuxq, socadmin and a controlled test message](../screenshots/ubuntu-server/ubuntu-raw-event-in-qradar.webp)

*Figure 3. **Successful transport checkpoint:** A QRadar raw event from `192.168.50.100` contains the Ubuntu hostname, account name and a controlled test message. This shows syslog receipt, but not necessarily perfect DSM normalization.*

## 4. QRadar Linux OS log-source onboarding

Initial Ubuntu traffic reached QRadar, but some messages were assigned to a **generic log-source/DSM**. This distinguished a working transport from the still-incomplete **parsing/mapping** stage.

A dedicated source was created with these observed settings:

| Property | Final lab value |
|---|---|
| Name | `Ubuntu-SOC-Server` |
| Log source type | `Linux OS` |
| Protocol | `Syslog` |
| Event Collector | QRadar console/event collector |
| Hostname in raw event | `linuxq` |
| Ubuntu source IP | `192.168.50.100` |
| Event payload | `linuxq socadmin: SOC-LAB ...` |

The log source identifier was adjusted to match the sender hostname in the syslog payload, `linuxq`, followed by saving and deployment during the onboarding work.

![QRadar Linux log-source settings](../screenshots/qradar/ubuntu-log-source-setup.webp)

*Figure 4. QRadar Linux OS log-source configuration. **Configuration evidence**, not the final proof of working mapping.*

### 4.1 Normalized event result

The verified final search showed:

- **Log source:** `Ubuntu-SOC-Server`.
- **Event name:** `Linux login messages Message`.
- **Raw message:** a generated Ubuntu `SOC-LAB` test payload.

![QRadar identifies the Ubuntu Linux OS log source](../screenshots/qradar/ubuntu-aql-correct-mapping.webp)

*Figure 5. **Successful validation checkpoint:** Linux events were classified under the dedicated Ubuntu source and displayed as a Linux event type.*

### 4.2 AQL search for a known test message

```sql
SELECT LOGSOURCENAME(logsourceid) AS Log_Source,
       QIDNAME(qid) AS Event_Name,
       UTF8(payload) AS Raw_Log
FROM events
WHERE UTF8(payload) ILIKE '%SOC-LAB Ubuntu FINAL TEST%'
LAST 24 HOURS
```

This query searches the chosen historical window; it is **not** a live continuously running search. Adjust the test phrase and `LAST` range when repeating it.

**Interpretation:** The final source mapping confirms Linux log attribution and parsing. It does not imply the complete Linux authentication/security use cases have already been built or tested.

## 5. Network troubleshooting case study: QRadar ICMP blocked

The Ubuntu-to-QRadar test initially returned no ping responses:

```bash
ping -c 4 192.168.50.10
```

Initial observation:

```text
4 packets transmitted, 0 received, 100% packet loss
```

However:

- QRadar-to-Ubuntu ping succeeded **4/4**.
- Ubuntu test syslog **was still visible in QRadar**.
- QRadar firewall inspection showed a `QChain` entry dropping ICMP echo requests (`icmptype 8`).

![QRadar QChain shows an ICMP drop rule](../screenshots/qradar/qchain-icmp-drop.png)

*Figure 6. Troubleshooting evidence: QRadar's firewall behavior explained why ICMP results did not match the successful syslog receipt.*

A narrowly scoped **temporary** lab exception was applied to test the hypothesis. A later Ubuntu ping succeeded:

![Ubuntu ICMP succeeds after the temporary lab exception](../screenshots/ubuntu-server/ubuntu-qradar-ping-success.png)

*Figure 7. **Successful network-test checkpoint:** Ubuntu received four ICMP replies. The temporary exception was intended for testing, and its later removal was **not verified** in the saved evidence.*

**Security follow-up:** Audit and remove unnecessary temporary firewall exceptions before using the lab on a more sensitive network. Do not equate ICMP success with secure, authenticated log transport; UDP syslog is unencrypted and best suited here to an isolated lab segment.

## 6. Linux/Wazuh status and scope limits

The Wazuh dashboard listed an Ubuntu agent associated with `linuxq`, but its status was **Disconnected** at the time of the captured screenshot. That result does **not** establish active Ubuntu-to-Wazuh telemetry or a complete Linux endpoint detection use case.

Linux Wazuh monitoring, SSH-authentication detections, process behavior detections and vulnerability validation will be documented **after** successful tests, not inferred from agent inventory alone.

The host account, operating-system build, interface and log source are **observed historical values**. They are not guarantees of future DHCP leases or system state.

## 7. Validation matrix

| Validation layer | Evidence | Status |
|---|---|---|
| Ubuntu network interface | `192.168.50.100/24` observed | **Verified historically** |
| pfSense gateway / internet | Previous ping tests | **Verified historically** |
| Rsyslog config syntax | `rsyslogd -N1` passed | **Verified** |
| Rsyslog restart | Restarted after file update | **Verified** |
| Syslog reception at QRadar | Raw Ubuntu `SOC-LAB` events | **Verified** |
| Linux OS source attribution | `Ubuntu-SOC-Server` and Linux event name | **Verified** |
| Final host-based filtering/persistence rules | Not tested | **Pending** |
| Ubuntu Wazuh agent active at final verification | Dashboard showed Disconnected | **Not validated** |
| Temporary QRadar ICMP exception cleaned up | No positive cleanup screenshot | **Pending audit** |

## 8. Screenshot checkpoints for next milestones

Following the project's screenshot policy, take new evidence **only after each successful validation**:

1. Linux Wazuh agent showing **Active** after reconnecting Ubuntu.
2. A simulated SSH login failure generating a corresponding SIEM/Wazuh detection alert.
3. A Linux sudo/admin event with original payload and appropriate QRadar log-source parsing.
4. A confirmed detection rule hit with the event ID, rule ID, endpoint and timestamp.

For each checkpoint, save a descriptive image inside `screenshots/ubuntu-server/` and add a sentence explaining what the result proves. Never publish raw credentials, session tokens or internal customer data.
