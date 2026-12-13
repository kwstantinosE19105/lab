# pfSense incident: WAN DHCP lease and default route lost

**Date:** December 10, 2026  
**Impact:** Windows Server 2016 couldn't download Wazuh Agent MSI, despite DNS resolution. pfSense itself couldn't reach external IPs.

## Symptoms

- Windows PowerShell `Invoke-WebRequest` to Wazuh packages failed.
- Windows DNS lookup eventually succeeded, but TCP/443 connectivity failed.
- `ping 1.1.1.1` from Windows returned `Destination host unreachable` from `192.168.50.1`.
- `ping -c 4 1.1.1.1` from pfSense returned `No route to host`.
- `netstat -rn -f inet` on pfSense initially had no default route and no WAN subnet entry.
- `ifconfig em0` showed `status: active` but **no IPv4 address**.

## Diagnosis

The physical (virtual) NIC link was up, but the pfSense WAN interface had lost its DHCP IPv4 lease. The lack of WAN address and default route prevented egress through VMware's NAT gateway.

## Resolution

In the pfSense FreeBSD shell:

```sh
dhclient em0
ifconfig em0
netstat -rn -f inet
ping -c 4 1.1.1.1
```

The system's FreeBSD `dhclient` implementation rejected `-v`, so the successful command was simply `dhclient em0`.

Observed DHCP response:

```text
DHCPOFFER from 192.168.112.254
DHCPACK from 192.168.112.254
bound to 192.168.112.128
```

![WAN lease restored](../screenshots/pfsense/pfsense-wan-dhcp-restored.png)

The routing table then included:

```text
default    192.168.112.2    UGS    em0
```

![Default route restored](../screenshots/pfsense/pfsense-default-route-restored.png)

Finally, `ping -c 4 1.1.1.1` completed with four replies, **0.0% packet loss**.

![Public IP ping verified](../screenshots/pfsense/pfsense-internet-ping-success.png)

## Lesson learned

Diagnose in order: endpoint DNS, TCP connectivity, gateway reachability, firewall WAN link, WAN IPv4 address, routing table, outbound reachability. An interface with an active link may still lack an address and route. Restoring DHCP was the tested solution; permanent lease resilience remains to be reviewed.
