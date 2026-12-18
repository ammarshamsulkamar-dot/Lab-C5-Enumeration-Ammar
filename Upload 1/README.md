# IKB21403 Vulnerability Analysis — Chapter 5: Enumeration Lab Report

| | |
|---|---|
| **Course** | IKB21403 Vulnerability Analysis |
| **Chapter** | 5 — Enumeration |
| **Name** | Muhammad Ammar Yaasir bin Shamsul Kamar |
| **Student ID** | 52215226094 |
| **Institution** | Universiti Kuala Lumpur (UniKL MIIT) |
| **Challenges completed** | 30 / 30 (minimum required: 10) |

---

## Table of Contents

- [Lab Environment](#lab-environment)
- [Section A — Basic Enumeration](#section-a--basic-enumeration)
  - [Challenge 1 — NetBIOS Enumeration](#challenge-1--netbios-enumeration)
  - [Challenge 2 — Fast Nmap Scan](#challenge-2--fast-nmap-scan)
  - [Challenge 3 — DNS Records](#challenge-3--dns-records)
  - [Challenge 4 — SNMPwalk](#challenge-4--snmpwalk)
  - [Challenge 5 — TTL OS Fingerprinting](#challenge-5--ttl-os-fingerprinting)
  - [Challenge 6 — Anonymous LDAP Query](#challenge-6--anonymous-ldap-query)
  - [Challenge 7 — SMTP VRFY / EXPN](#challenge-7--smtp-vrfy--expn)
  - [Challenge 8 — NTP Enumeration](#challenge-8--ntp-enumeration)
  - [Challenge 9 — FTP Banner](#challenge-9--ftp-banner)
  - [Challenge 10 — Anonymous FTP Login](#challenge-10--anonymous-ftp-login)
- [Section B — Intermediate Enumeration](#section-b--intermediate-enumeration)
  - [Challenge 11 — SMB NSE Enumeration](#challenge-11--smb-nse-enumeration)
  - [Challenge 12 — Enum4linux](#challenge-12--enum4linux)
  - [Challenge 13 — NFS Exports](#challenge-13--nfs-exports)
  - [Challenge 14 — SNMP NSE](#challenge-14--snmp-nse)
  - [Challenge 15 — DNS Zone Transfer](#challenge-15--dns-zone-transfer)
  - [Challenge 16 — Version Detection](#challenge-16--version-detection)
  - [Challenge 17 — OS Detection](#challenge-17--os-detection)
  - [Challenge 18 — Finger Enumeration](#challenge-18--finger-enumeration)
  - [Challenge 19 — RPC Info](#challenge-19--rpc-info)
  - [Challenge 20 — DNSSEC Enumeration](#challenge-20--dnssec-enumeration)
- [Section C — Advanced Enumeration](#section-c--advanced-enumeration)
  - [Challenge 21 — Windapsearch LDAP](#challenge-21--windapsearch-ldap)
  - [Challenge 22 — Correlation Table](#challenge-22--correlation-table)
  - [Challenge 23 — DNS Cache Snooping](#challenge-23--dns-cache-snooping)
  - [Challenge 24 — Wireshark OS Detection](#challenge-24--wireshark-os-detection)
  - [Challenge 25 — IKE Scan VPN Fingerprinting](#challenge-25--ike-scan-vpn-fingerprinting)
  - [Challenge 26 — Full Enumeration Profile](#challenge-26--full-enumeration-profile)
  - [Challenge 27 — IPv6 Discovery](#challenge-27--ipv6-discovery)
  - [Challenge 28 — NTP Trace](#challenge-28--ntp-trace)
  - [Challenge 29 — SMTP Enumeration via Nmap](#challenge-29--smtp-enumeration-via-nmap)
  - [Challenge 30 — Final CTF Enumeration](#challenge-30--final-ctf-enumeration)
- [Conclusion](#conclusion)

---

## Lab Environment

All machines ran as virtual machines in VMware on an isolated NAT network (192.168.89.0/24). The vulnerable target was never connected to an untrusted network.

| Machine | Role | IP address | Notes |
|---|---|---|---|
| Kali Linux | Attacker | 192.168.89.128 | Nmap 7.99, enum4linux, dig, ike-scan, Wireshark 4.6.6 |
| Windows 10 Pro (build 18363) | Attacker / second target | 192.168.89.134 | Used for `nbtstat` and `ping`; SNMP target |
| Metasploitable 2 | Main victim | 192.168.89.135 | Deliberately vulnerable Ubuntu Linux |
| VMware NAT | Gateway / DNS | 192.168.89.1, .2, .254 | VMware network services |

Kali's own address was checked first, then the target IP was found with a ping sweep from Kali:

```bash
ifconfig eth0
sudo nmap -sn 192.168.89.0/24
```

![Kali IP address](setup-kali-ip.png)
![Ping sweep, day 1](setup-ping-sweep.png)

The sweep found 6 hosts. After removing Kali (.128), Windows 10 (.134) and the VMware addresses (.1, .2, .254), the only host left was 192.168.89.135, which is Metasploitable 2. The sweep was repeated on the second lab day to confirm the addresses had not changed:

![Ping sweep, day 2](setup-ping-sweep-day2.png)

**Lab services added for testing:** Metasploitable 2 does not run SNMP, LDAP, NTP, Active Directory or an IPsec VPN. For those challenges, the missing service was first shown to be closed on Metasploitable 2, and then the technique was demonstrated on a service set up for this lab:

| Service | Host | Used in |
|---|---|---|
| SNMP (community `public`) | Windows 10 | Challenges 4, 14, 22 |
| OpenLDAP (slapd), `dc=example,dc=com` | Kali | Challenge 6 |
| NTP (ntpsec) | Kali | Challenges 8, 28 |
| Samba Active Directory, `lab.local` | Kali | Challenge 21 |
| strongSwan IPsec VPN | Kali | Challenge 25 |

Public, intentionally open targets were used for DNS: `google.com`, the training domain `zonetransfer.me`, and the DNS root zone.

---

# Section A — Basic Enumeration

## Challenge 1 — NetBIOS Enumeration

**Objective:** Get the hostname, workgroup and active NetBIOS services of the target.

**Attacker:** Windows 10 (192.168.89.134)
**Target:** Metasploitable 2 (192.168.89.135)

**Command:**
```cmd
nbtstat -a 192.168.89.135
```

**Result:**

![NetBIOS enumeration](challenge1.png)

| Name | Code | Type | Meaning |
|---|---|---|---|
| METASPLOITABLE | <00> | UNIQUE | Hostname |
| METASPLOITABLE | <03> | UNIQUE | Messenger service |
| METASPLOITABLE | <20> | UNIQUE | File server service (SMB) |
| \_\_MSBROWSE\_\_ | <01> | GROUP | Master browser |
| WORKGROUP | <00> | GROUP | Workgroup name |
| WORKGROUP | <1D> | UNIQUE | Master browser for the subnet |
| WORKGROUP | <1E> | GROUP | Browser service elections |

**Analysis:** The target's hostname is METASPLOITABLE and it belongs to WORKGROUP. The most important entry is <20>, because it shows that the file sharing service is running, so SMB can be enumerated further. The <1D> and MSBROWSE entries show that the target is also the master browser for this network. The MAC address is shown as 00-00-00-00-00-00, which is common for Samba on Linux and suggests that this is not a real Windows machine.

**Security risk:** This information was collected without any username or password. An attacker can use it to identify the machine and target its SMB service.

**Recommendation:** Disable NetBIOS if it is not needed, block ports 137-139 and 445 from untrusted networks, and limit SMB access to authorised users only.

---

## Challenge 2 — Fast Nmap Scan

**Objective:** Quickly find the open ports on the target.

**Attacker:** Kali Linux (192.168.89.128)
**Target:** Metasploitable 2 (192.168.89.135)

**Command:**
```bash
nmap -F 192.168.89.135
```

**Result:** 18 open ports, 82 closed ports.

![Fast Nmap scan](challenge2.png)

| Category | Open ports |
|---|---|
| File transfer / sharing | 21 (ftp), 139 (netbios-ssn), 445 (microsoft-ds), 2049 (nfs), 2121 (ccproxy-ftp) |
| Remote access | 22 (ssh), 23 (telnet), 513 (login), 514 (shell), 5900 (vnc), 6000 (X11) |
| Web | 80 (http), 8009 (ajp13) |
| Database | 3306 (mysql), 5432 (postgresql) |
| Mail, DNS and RPC | 25 (smtp), 53 (domain), 111 (rpcbind) |

**Analysis:** The -F option scans the 100 most common ports, so the scan took only 0.68 seconds. The target has a large attack surface because many services are running on one machine. Ports 139 and 445 support the Challenge 1 result, where the <20> entry showed that file sharing was active. The service names here are based on port numbers only, so a version scan is needed to confirm them (Challenge 16).

**Security risk:** FTP, Telnet, rlogin (513) and rsh (514) send data without encryption, so credentials can be captured on the network. The database ports are also reachable from other machines.

**Recommendation:** Close unused services, replace Telnet, rlogin and rsh with SSH, and use a firewall to limit access to the database, NFS and SMB ports.

---

## Challenge 3 — DNS Records

**Objective:** Collect the public DNS records of a domain.

**Attacker:** Kali Linux (192.168.89.128)
**Target domain:** google.com (public DNS)

**Commands:**
```bash
nslookup google.com
dig ANY google.com @8.8.8.8
dig MX google.com @8.8.8.8
```

**Result:**

![nslookup](challenge3a.png)
![dig ANY](challenge3b.png)
![dig MX](challenge3c.png)

| Record | Finding | Meaning |
|---|---|---|
| A | 74.125.68.101, .113, .138, .100, .102, .139 | IPv4 addresses |
| AAAA | 2404:6800:4003:c02::66, ::71, ::65, ::8b | IPv6 addresses |
| MX | smtp.google.com (priority 10) | Mail server |
| NS | ns2.google.com, ns3.google.com | DNS servers |
| SOA | ns1.google.com | Primary DNS server |
| TXT | SPF record and domain verification records | Email policy and third-party services |
| CAA | pki.goog | Certificate authority allowed to issue certificates |

**Analysis:** The domain has several IPv4 and IPv6 addresses, which helps with load balancing and availability. nslookup returned different addresses (173.194.41.x) from dig (74.125.68.x) because the two commands used different DNS servers: nslookup used the VMware DNS at 192.168.89.2, while dig used 8.8.8.8. The nslookup result is also marked "Non-authoritative answer", which means it did not come directly from Google's own DNS servers. The TXT records show names such as Atlassian, OneTrust, Cisco and Apple, which hints at services linked to the organisation.

**Security risk:** DNS records are public, but they help an attacker map mail servers, DNS servers and third-party services without touching the target directly.

**Recommendation:** Publish only necessary records, remove old TXT verification records, and restrict zone transfers.

---

## Challenge 4 — SNMPwalk

**Objective:** Use the default SNMP community string `public` to read system information from a target.

**Attacker:** Kali Linux (192.168.89.128)
**Targets:** Metasploitable 2 (192.168.89.135) and Windows 10 (192.168.89.134)

### Part 1: Metasploitable 2

**Commands:**
```bash
snmpwalk -v1 -c public 192.168.89.135
sudo nmap -sU -p161 192.168.89.135
```

![SNMP timeout](challenge4a.png)
![Port 161 closed](challenge4b.png)

**Result:** snmpwalk returned "Timeout: No Response", and Nmap showed UDP port 161 as closed. SNMP is not running on Metasploitable 2, so a second target was needed.

### Part 2: Windows 10

**Lab setup:** The SNMP service was installed on the Windows 10 VM and configured with the read-only community string `public`. Only the Kali IP was allowed to query it, and UDP port 161 was opened in Windows Firewall. This simulates a common misconfiguration in real networks.

Commands used in an Administrator PowerShell on Windows 10:
```powershell
Add-WindowsCapability -Online -Name "SNMP.Client~~~~0.0.1.0"
Get-Service SNMP
reg add HKLM\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities /v public /t REG_DWORD /d 4 /f
reg add HKLM\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\PermittedManagers /v 2 /t REG_SZ /d 192.168.89.128 /f
New-NetFirewallRule -DisplayName SNMP -Direction Inbound -Protocol UDP -LocalPort 161 -Action Allow
Restart-Service SNMP
```

![SNMP service running](challenge4-setup1.png)
![Administrator PowerShell](challenge4-setup2.png)
![Community string and permitted manager](challenge4-setup3.png)
![Firewall rule for UDP 161](challenge4-setup4.png)

**Commands:**
```bash
snmpwalk -v1 -c public 192.168.89.134 1.3.6.1.2.1.1
snmpwalk -v1 -c public 192.168.89.134 1.3.6.1.2.1.2.2.1.2
snmpwalk -v1 -c public 192.168.89.134 1.3.6.1.2.1.25.4.2.1.2 | head -20
```

**1. System information**

![System information](challenge4c.png)

| OID | Value | Meaning |
|---|---|---|
| sysDescr (1.1.0) | Hardware: Intel64 Family 6 Model 151 – Software: Windows Version 6.3 (Build 18363) | OS and CPU |
| sysObjectID (1.2.0) | 1.3.6.1.4.1.311.1.1.3.1.1 | Microsoft Windows workstation |
| sysUpTime (1.3.0) | 0:01:08.25 | Time since the SNMP service started |
| sysContact (1.4.0) | (empty) | No admin contact set |
| sysName (1.5.0) | DESKTOP-BRFTOCP | Computer name |
| sysLocation (1.6.0) | (empty) | No location set |
| sysServices (1.7.0) | 76 | Services offered by the host |

**2. Network interface list**

![Network interfaces](challenge4d.png)

The names were returned as Hex-STRING values and decoded to text:

| Index | Interface |
|---|---|
| 1 | Software Loopback Interface 1 |
| 2 | Microsoft 6to4 Adapter |
| 3 | Microsoft IP-HTTPS Platform Adapter |
| 4 | Microsoft Kernel Debug Network Adapter |
| 5 | Microsoft Teredo Tunneling Adapter |
| 6 | Intel(R) 82574L Gigabit Network Connection |
| 7–9 | Intel 82574L filter drivers (WFP and QoS Packet Scheduler) |

**3. Running processes**

![Running processes](challenge4e.png)

The first 20 processes included System, Registry, smss.exe, csrss.exe, wininit.exe, winlogon.exe, services.exe, lsass.exe, several svchost.exe, fontdrvhost.exe and taskhostw.exe.

**Analysis:** With only the default community string, the Windows host revealed its OS version, CPU type, computer name, network adapters and running processes. Build 18363 is Windows 10 version 1909; Windows reports "6.3" in sysDescr for compatibility. The Intel 82574L adapter is the network card that VMware emulates, which shows that the target is a virtual machine. The sysUpTime value is short because the SNMP service had just been restarted. The process list shows lsass.exe, which stores login credentials and is a common target for attacks. Running software such as antivirus could also be identified the same way.

**Security risk:** SNMPv1 sends the community string in plain text, and `public` is a well-known default. An attacker can use this information to plan attacks against the OS version, the machine and its running software without logging in.

**Recommendation:** Disable SNMP if it is not needed. Otherwise, use SNMPv3 with authentication and encryption, replace `public` with a strong community string, allow only trusted management hosts, and block UDP 161 at the network firewall.

---

## Challenge 5 — TTL OS Fingerprinting

**Objective:** Guess the operating system of each target from the TTL value in its ping replies.

**Attacker:** Kali Linux (192.168.89.128) and Windows 10 (192.168.89.134)
**Targets:** Metasploitable 2 (192.168.89.135) and Windows 10 (192.168.89.134)

**Lab setup:** Windows Firewall blocks ping by default, so an inbound ICMPv4 echo rule was added on the Windows 10 VM for this test:

```powershell
New-NetFirewallRule -DisplayName ICMP -Protocol ICMPv4 -IcmpType 8 -Direction Inbound -Action Allow
```

![ICMP firewall rule](challenge5-setup.png)

**Commands:**
```cmd
ping 192.168.89.135
```
```bash
ping -c 4 192.168.89.135
ping -c 4 192.168.89.134
```

**Result:**

![Ping from Windows](challenge5.png)
![Ping Metasploitable from Kali](challenge5b.png)
![Ping Windows from Kali](challenge5c.png)

| Source | Target | Packets | TTL | OS guess |
|---|---|---|---|---|
| Windows 10 | 192.168.89.135 | 4 sent, 4 received | 64 | Linux / Unix |
| Kali | 192.168.89.135 | 4 sent, 4 received | 64 | Linux / Unix |
| Kali | 192.168.89.134 | 4 sent, 4 received | 128 | Windows |

**Analysis:** Each operating system starts packets with a default TTL value: Linux/Unix uses 64, Windows uses 128 and many Cisco/BSD devices use 255. The TTL goes down by 1 at each router. All machines here are on the same subnet (192.168.89.0/24), so the values arrived unchanged. Metasploitable 2 showed TTL 64 from both attackers, which matches Linux. Windows 10 showed TTL 128, which matches Windows. These guesses agree with the Samba NetBIOS table in Challenge 1 and the Windows sysDescr in Challenge 4. TTL fingerprinting is still only a guess, because an administrator can change the default value, so it was confirmed with `nmap -O` in Challenge 17.

**Security risk:** A simple ping, with no login, tells an attacker which OS is running, which helps them choose suitable exploits.

**Recommendation:** Block ICMP echo requests from untrusted networks at the firewall, and do not rely on hiding the TTL alone, since other fingerprinting methods exist.

---

## Challenge 6 — Anonymous LDAP Query

**Objective:** Check whether an LDAP directory can be read with an anonymous bind (no username or password).

**Attacker:** Kali Linux (192.168.89.128)
**Targets:** Metasploitable 2 (192.168.89.135) and an OpenLDAP server on Kali (192.168.89.128)

### Part 1: Metasploitable 2

Port 389 (LDAP) did not appear in the fast scan (Challenge 2) or the version scan (Challenge 16), so Metasploitable 2 does not run an LDAP server. To test the technique, an OpenLDAP server (slapd) was installed on Kali for this lab with the domain `example.com`, two sample users and one group.

### Part 2: OpenLDAP on Kali

**Command:**
```bash
ldapsearch -x -H ldap://192.168.89.128 -b "dc=example,dc=com"
```

| Option | Meaning |
|---|---|
| `-x` | Simple authentication; with no `-D` username, this is an anonymous bind |
| `-H ldap://192.168.89.128` | LDAP server address (port 389) |
| `-b "dc=example,dc=com"` | Base of the directory to search |

**Result:**

![Anonymous LDAP query part 1](challenge6b.png)
![Anonymous LDAP query part 2](challenge6c.png)

Result: `0 Success`, 6 entries, 7 responses.

| Entry | Type | Details revealed |
|---|---|---|
| dc=example,dc=com | Organization | Organization name "Lab" |
| ou=people | Organizational unit | Container for users |
| ou=groups | Organizational unit | Container for groups |
| uid=ali | User (inetOrgPerson) | Full name Ali Ahmad, description "IT Administrator" |
| uid=siti | User (inetOrgPerson) | Full name Siti Aminah, description "HR Officer" |
| cn=Domain Admins | Group (groupOfNames) | Member: uid=ali |

**Analysis:** The server allowed an anonymous bind and returned the whole directory structure: the organization, both organizational units, both user accounts with their full names and job descriptions, and the Domain Admins group with its member. This matches the lab sheet's "anonymous bind allowed" outcome. The most valuable finding is that **ali**, the IT Administrator, is a member of Domain Admins, so an attacker now knows exactly which account to target. The `userPassword` attribute was not returned, because the default OpenLDAP access rules only allow passwords to be used for authentication and never read. So the directory leaks structure and roles, but not credentials.

**Security risk:** Anonymous read access gives attackers a list of valid usernames, real names, job roles and privileged group membership, which helps with password guessing, phishing and choosing high-value targets.

**Recommendation:** Disable anonymous binds (`olcDisallows: bind_anon` and `olcRequires: authc` in OpenLDAP), limit read access with ACLs to authenticated users, and use LDAPS (port 636) or StartTLS so queries and credentials are encrypted.

---

## Challenge 7 — SMTP VRFY / EXPN

**Objective:** Check whether the mail server reveals valid usernames through the SMTP VRFY and EXPN commands.

**Attacker:** Kali Linux (192.168.89.128)
**Target:** Metasploitable 2 (192.168.89.135), port 25

**Commands:**
```bash
nc 192.168.89.135 25
HELO kali
VRFY root
VRFY msfadmin
VRFY fakeuser123
EXPN admin
QUIT
```

**Result:**

![SMTP banner](challenge7a.png)
![SMTP VRFY and EXPN](challenge7.png)

| Command | Reply | Meaning |
|---|---|---|
| (connect) | 220 metasploitable.localdomain ESMTP Postfix (Ubuntu) | Banner reveals hostname, mail software and OS |
| HELO kali | 250 metasploitable.localdomain | Server accepted the greeting |
| VRFY root | 252 2.0.0 root | User exists |
| VRFY msfadmin | 252 2.0.0 msfadmin | User exists |
| VRFY fakeuser123 | 550 5.1.1 User unknown in local recipient table | User does not exist |
| EXPN admin | 502 5.5.2 Error: command not recognized | EXPN is disabled |
| QUIT | 221 2.0.0 Bye | Session closed |

**Analysis:** The banner shows that the server runs Postfix on Ubuntu, which matches the Linux result from Challenge 5. EXPN is disabled, so mailing lists and aliases cannot be expanded. VRFY is still enabled, however. Code 252 normally means the server "cannot verify" a user, which the lab sheet lists as a hardened response. In this case the server gave 252 to the real users root and msfadmin, but 550 "User unknown" to the made-up user fakeuser123. Because the replies are different, an attacker can still tell valid users from invalid ones. This confirmed two valid accounts without any login.

**Security risk:** An attacker can test a list of common names to build a list of real users, then use it for password guessing against SSH, FTP or Telnet, or for phishing.

**Recommendation:** Disable VRFY in Postfix by adding `disable_vrfy_command = yes` to `/etc/postfix/main.cf`, keep EXPN disabled, hide the software name in the banner, and limit failed attempts so user guessing is slow.

---

## Challenge 8 — NTP Enumeration

**Objective:** Use `ntpq` to list an NTP server's time sources (peers) and find which one it trusts.

**Attacker / NTP server:** Kali Linux (192.168.89.128), running ntpsec
**Also checked:** Metasploitable 2 (192.168.89.135)

### Part 1: Metasploitable 2

**Commands:**
```bash
sudo nmap -sU -p123 192.168.89.135
ntpq -p 192.168.89.135
```

![NTP closed on Metasploitable](challenge8a.png)

**Result:** UDP port 123 was closed and ntpq replied "Socket error; probably ntpd is not running". Metasploitable 2 does not run an NTP server, so an NTP server (ntpsec) was installed on Kali for this lab.

### Part 2: ntpsec on Kali

**Setup:**
```bash
sudo apt install -y ntpsec
sudo sed -i 's/ noquery//' /etc/ntpsec/ntp.conf
sudo systemctl restart ntpsec
```

![ntpsec installed](challenge8-install.png)

The Part 1 screenshot also shows the `restrict` lines after `noquery` was removed and ntpsec running. The service log confirms it listening on eth0 192.168.89.128:123:

![ntpsec listening](challenge8-listening.png)

**Command:**
```bash
ntpq -p
```

![NTP peer list](challenge8b.png)

| Peer | Refid | Stratum | Reach | Status |
|---|---|---|---|---|
| server1.kamon.la | 43.216.110.218 | 2 | 77 | `*` selected peer |
| 47.254.196.78 | 202.185.190.217 | 2 | 73 | `+` good candidate |
| time.unisza.edu.my | 185.125.190.122 | 3 | 24 | `+` good candidate |
| 87.76.160.138 | 216.239.35.0 | 2 | 37 | `+` good candidate |
| 47.250.159.216 | 100.100.61.88 | 3 | 77 | `+` good candidate |
| time.unisza.edu.my | 185.125.190.122 | 3 | 53 | `-` rejected (outlier) |
| 103.26.47.197 | 185.125.190.122 | 3 | 77 | `-` rejected (outlier) |
| 0–3.debian.pool.ntp.org | .POOL. | 16 | 0 | Pool entries used to find servers |
| 4 IPv6 addresses | .INIT. | 16 | 0 | Never reached |

**Analysis:** The server uses the Debian NTP pool to find upstream servers, and picked server1.kamon.la as its main time source, marked with `*`. That peer is stratum 2, so the Kali server itself runs at stratum 3. Peers marked `+` are backups, and `-` peers were rejected because their time was further from the others. The four IPv6 peers stayed at `.INIT.` with reach 0 because the lab network has no IPv6 internet access. Reach is shown in octal: 77 means the last six polls succeeded, and it would reach 377 after eight. Some peers, such as time.unisza.edu.my, are Malaysian university servers, which reveals the server's likely region.

A remote query (`ntpq -p 192.168.89.128`) timed out even after the restriction was loosened, so in this setup the peer list was only readable from the server itself.

**Security risk:** If remote NTP queries are allowed, an attacker can learn a server's time sources, network region and upstream infrastructure. Old NTP servers that answer large queries, such as `monlist`, can also be abused for DDoS amplification attacks.

**Recommendation:** Keep `noquery` in the default `restrict` line so only localhost can query the server, block UDP 123 from untrusted networks, and keep NTP software up to date.

---

## Challenge 9 — FTP Banner

**Objective:** Identify the FTP server software and version from its banner.

**Attacker:** Kali Linux (192.168.89.128)
**Target:** Metasploitable 2 (192.168.89.135), ports 21 and 2121

**Commands:**
```bash
nc 192.168.89.135 21
nc 192.168.89.135 2121
```

**Result:**

![FTP banners](challenge9.png)

| Port | Banner | Software and version |
|---|---|---|
| 21 | 220 (vsFTPd 2.3.4) | vsFTPd 2.3.4 |
| 2121 | 220 ProFTPD 1.3.1 Server (Debian) [::ffff:192.168.89.135] | ProFTPD 1.3.1 on Debian |

**Analysis:** The target runs two different FTP servers. Port 21 runs vsFTPd 2.3.4. This version is well known because the copy published on the official download site in 2011 contained a backdoor (CVE-2011-2523), which gives a remote shell to an attacker. Port 2121 runs ProFTPD 1.3.1, an old release that is no longer supported. In Challenge 2, Nmap guessed port 2121 as "ccproxy-ftp" from the port number only, and the banner shows the real service. The ProFTPD banner also says Debian, which supports the Linux result from Challenge 5, and the `::ffff:` address shows that the server listens on an IPv6 socket that also accepts IPv4 connections (confirmed in Challenge 27). Both banners were read without logging in.

**Security risk:** The exact version lets an attacker search for matching public exploits straight away. vsFTPd 2.3.4 in particular has a known backdoor exploit.

**Recommendation:** Update or remove vsFTPd 2.3.4 and ProFTPD 1.3.1, run only one FTP service if needed, hide version details in the banners (for example `ServerIdent off` in ProFTPD), and use SFTP or FTPS instead of plain FTP.

---

## Challenge 10 — Anonymous FTP Login

**Objective:** Check whether the FTP server allows login with the anonymous account, and list what can be read.

**Attacker:** Kali Linux (192.168.89.128)
**Target:** Metasploitable 2 (192.168.89.135), ports 21 (vsFTPd 2.3.4) and 2121 (ProFTPD 1.3.1)

**Commands:**
```bash
ftp 192.168.89.135
user anonymous
pwd
ls -la
bye

ftp 192.168.89.135 2121
```

**Result:**

![Anonymous FTP login](challenge10a.png)
![Failed login](challenge10b.png)
![ProFTPD anonymous login refused](challenge10c.png)

| Step | Reply | Meaning |
|---|---|---|
| Wrong username, any password | 530 Login incorrect | Normal login needs valid credentials |
| `user anonymous` + any password | 230 Login successful | Anonymous access is allowed |
| (after login) | Remote system type is UNIX | Server OS type revealed |
| `pwd` | Remote directory: / | Anonymous user is placed in its own root folder |
| `ls -la` | Only `.` and `..`, owner 65534, dated Mar 17 2010 | Folder is empty and readable |
| `user anonymous` on port 2121 (ProFTPD 1.3.1) | 331 Password required for anonymous, then 530 Login incorrect | Anonymous access is blocked |

**Analysis:** The vsFTPd server accepted the username `anonymous` with any password, while a normal username with a wrong password was rejected with 530. After login, the server reported a UNIX system, which matches the Linux results from Challenges 5 and 9. The anonymous user was placed in `/`, but this is a restricted (chroot) folder, not the real root of the system. The listing showed only `.` and `..`, so no files were exposed this time. The owner ID 65534 is the `nobody` account, and the 2010 date suggests the folder has not changed since the VM was built. Even with an empty folder, the login itself gives an attacker an authenticated session on vsFTPd 2.3.4, the version with the known backdoor found in Challenge 9. The second FTP server on port 2121 (ProFTPD 1.3.1) refused the same anonymous login with 530. This shows that the two FTP services on the same machine are configured differently, and only vsFTPd on port 21 allows anonymous access.

**Security risk:** Anonymous FTP lets anyone connect without an account. If sensitive files are placed in the folder later, or if uploads are allowed, attackers could read data or store malicious files. FTP also sends all data in plain text.

**Recommendation:** Disable anonymous login by setting `anonymous_enable=NO` in `/etc/vsftpd.conf`, keep `anon_upload_enable=NO`, update vsFTPd, and use SFTP for file transfers.

---

# Section B — Intermediate Enumeration

## Challenge 11 — SMB NSE Enumeration

**Objective:** Use Nmap's SMB scripts to identify the target's OS, domain and user accounts.

**Attacker:** Kali Linux (192.168.89.128)
**Target:** Metasploitable 2 (192.168.89.135), port 445

**Commands:**
```bash
nmap --script smb-os-discovery -p445 192.168.89.135
sudo nmap --script smb-enum-users -p445 192.168.89.135
```

### Part 1: OS discovery

![SMB OS discovery and start of user list](challenge11a.png)

| Field | Value |
|---|---|
| OS | Unix (Samba 3.0.20-Debian) |
| Computer name | metasploitable |
| Domain name | localdomain |
| FQDN | metasploitable.localdomain |
| System time | 2026-12-18T05:06:03-05:00 |

### Part 2: User enumeration

The first part of the user list (backup, bin, bind, daemon) is at the bottom of the Part 1 screenshot; the rest of the list follows:

![SMB users part 2](challenge11c.png)

| Account | RID | Flags | Note |
|---|---|---|---|
| user | 3002 | Normal user account | Enabled; full name "just a user,111,," |
| root | 1000 | Account disabled, Normal user account | Superuser |
| service | 3004 | Account disabled, Normal user account | Custom account |
| postgres | 1216 | Account disabled, Normal user account | "PostgreSQL administrator" |
| backup, bin, bind, daemon, nobody, postfix, proftpd, proxy, sshd, sync, sys, syslog, telnetd, tomcat55, uucp, www-data | various | Account disabled, Normal user account | System and service accounts |

**Analysis:** The target runs Samba 3.0.20 on Debian, which confirms the Linux results from Challenges 5, 9 and 10 and explains the Samba-style NetBIOS table in Challenge 1. The script also revealed the full hostname (metasploitable.localdomain) and the server's clock. The user scan returned the Linux accounts through SMB without a password. Most are marked "Account disabled" in Samba, but they still exist on the system. The account `user` is enabled, and `root` matches the user confirmed through SMTP VRFY in Challenge 7. The account names also reveal installed software, such as postgres, proftpd, tomcat55, bind and telnetd, which matches the open ports from Challenge 2.

**Security risk:** A full list of valid usernames lets an attacker focus password-guessing attacks on SSH, FTP and Telnet. Samba 3.0.20 is also an old version with known critical vulnerabilities, including CVE-2007-2447 (the "username map script" command injection).

**Recommendation:** Update Samba, block anonymous (null session) access by setting `restrict anonymous = 2`, block ports 139 and 445 from untrusted networks, and remove unused accounts.

---

## Challenge 12 — Enum4linux

**Objective:** Use enum4linux to collect users, groups, shares, NetBIOS names and password policy from the SMB service.

**Attacker:** Kali Linux (192.168.89.128)
**Target:** Metasploitable 2 (192.168.89.135)

**Command:**
```bash
enum4linux -a 192.168.89.135 | tee enum4linux.txt
```
The output was saved to a file, and `grep` was used to show each section. The scan finished with "enum4linux complete":

![enum4linux complete](challenge12-complete.png)

### 1. Target, workgroup and NetBIOS

![Target and NetBIOS](challenge12a.png)
![Nbtstat section from the saved file](challenge12-nbtstat.png)

The scan used an empty username and password. It found the workgroup **WORKGROUP**, and the NetBIOS table matched Challenge 1: METASPLOITABLE <00>, <03> and <20>, the master browser entries, and MAC address 00-00-00-00-00-00.

### 2. Users

![Users](challenge12b.png)

35 accounts were found, including:

| Type | Accounts |
|---|---|
| Login users | root (rid 0x3e8), msfadmin (0xbb8), user (0xbba), service (0xbbc) |
| Service accounts | postgres, mysql, ftp, proftpd, sshd, telnetd, tomcat55, distccd, postfix, bind, dhcp, www-data |
| System accounts | daemon, bin, sys, sync, games, man, lp, mail, news, uucp, proxy, backup, list, irc, gnats, nobody, libuuid, syslog, klog |

### 3. Groups

![Groups](challenge12c.png)

| SID | Group |
|---|---|
| S-1-5-21-1042354039-2475377354-766472396-512 | METASPLOITABLE\Domain Admins |
| S-1-5-21-1042354039-2475377354-766472396-513 | METASPLOITABLE\Domain Users |

### 4. SMB shares

![Shares](challenge12d.png)

| Share | Type | Comment |
|---|---|---|
| print$ | Disk | Printer Drivers |
| tmp | Disk | oh noes! |
| opt | Disk | (none) |
| IPC$ | IPC | IPC Service (metasploitable server (Samba 3.0.20-Debian)) |
| ADMIN$ | IPC | IPC Service (metasploitable server (Samba 3.0.20-Debian)) |

### 5. Password policy

The password policy appears in the lower half of the Groups screenshot above.

enum4linux connected using a NULL share (no username or password) over port 139 and found two domains: METASPLOITABLE and Builtin. The minimum password length is **5**.

**Analysis:** Everything above was collected with a null session, using no credentials at all. enum4linux confirmed the Challenge 1 and Challenge 11 results and added more detail. It found 35 accounts, including **msfadmin**, and four real login users (root, msfadmin, user, service). The domain SID was revealed, together with the Domain Admins (RID 512) and Domain Users (RID 513) groups. Five shares were listed. The `tmp` share stands out: it is a disk share with the comment "oh noes!", which suggests a deliberately exposed folder (confirmed readable in Challenge 30). The `opt` share has no description. The password policy allows passwords as short as 5 characters. Combined with the user list, this makes password guessing much easier.

**Security risk:** An attacker gets valid usernames, group names, shares and the password rules without logging in. Open shares such as `tmp` may allow reading or writing files, and the weak minimum length makes brute-force attacks practical.

**Recommendation:** Disable null sessions (`restrict anonymous = 2` in smb.conf), remove or restrict unnecessary shares such as `tmp` and `opt`, set a minimum password length of at least 12 with account lockout, and update Samba 3.0.20.

---

## Challenge 13 — NFS Exports

**Objective:** List the folders the target shares over NFS and who is allowed to access them.

**Attacker:** Kali Linux (192.168.89.128)
**Target:** Metasploitable 2 (192.168.89.135), port 2049

**Commands:**
```bash
showmount -e 192.168.89.135

sudo mkdir -p /mnt/nfs
sudo mount -t nfs -o ro,nolock 192.168.89.135:/ /mnt/nfs
ls /mnt/nfs
sudo umount /mnt/nfs
```

**Result:**

![NFS exports](challenge13a.png)
![NFS mount test](challenge13b.png)

| Export | Allowed clients | Meaning |
|---|---|---|
| / | * | The entire root filesystem is shared with any host |

In the mount screenshot, the `apt install`, `ls /mnt/nfs/home` and `umount` lines failed only because of extra characters typed by mistake (`VV`); they are not part of the result. The export was mounted **read-only** from Kali, and the listing showed the target's whole filesystem: bin, boot, cdrom, dev, etc, home, initrd, lib, lost+found, media, mnt, opt, proc, root, sbin, srv, sys, tmp, usr, var and vmlinuz.

**Analysis:** NFS port 2049 was already found open in Challenge 2. The showmount query worked without any login and revealed one export: `/`, the root of the filesystem, shared with `*`, which means any machine on the network may mount it. The mount test proved it: an outside machine could browse system folders such as `/etc` and `/root` and the home folders of the users found in Challenges 11 and 12. This is far more serious than the lab sheet's example, where only `/home` and `/public` are shared. The read-only option was used so the target was not changed.

**Security risk:** An attacker can mount the target's whole filesystem from their own machine. This can expose password hashes in `/etc/shadow`, SSH keys and private files. If the export is writable, an attacker could also add their own SSH key to a user's folder and log in without a password.

**Recommendation:** Never export `/`. Share only the folders that are needed, limit each export to specific trusted IP addresses instead of `*`, use `ro` (read-only) and `root_squash` in `/etc/exports`, and block port 2049 from untrusted networks.

---

## Challenge 14 — SNMP NSE

**Objective:** Use Nmap's SNMP scripts to read the OS description and running processes from a target.

**Attacker:** Kali Linux (192.168.89.128)
**Target:** Windows 10 (192.168.89.134), UDP port 161, community string `public` (set up in Challenge 4)

**Commands:**
```bash
sudo nmap -sU -p161 --script=snmp-sysdescr 192.168.89.134
sudo nmap -sU -p161 --script=snmp-processes 192.168.89.134 | head -40
```

### Part 1: OS description

![snmp-sysdescr](challenge14a.png)

| Field | Value |
|---|---|
| Port | 161/udp open snmp |
| Hardware | Intel64 Family 6 Model 151 Stepping 2 AT/AT COMPATIBLE |
| Software | Windows Version 6.3 (Build 18363 Multiprocessor Free) |
| System uptime | 42.46s (4246 timeticks) |
| MAC address | 00:0C:29:E0:7B:54 (VMware) |

The script returned the same sysDescr as the snmpwalk in Challenge 4, in a single Nmap command. Build 18363 is Windows 10 version 1909. The uptime counts from when the SNMP service last started, not from when Windows booted, so it is short. The MAC address prefix 00:0C:29 belongs to VMware, which shows that the target is a virtual machine.

### Part 2: Running processes

![snmp-processes scan start](challenge14b-header.png)
![snmp-processes](challenge14b.png)

| PID | Process | Path / parameters |
|---|---|---|
| 1 | System Idle Process | — |
| 4 | System | — |
| 88 | Registry | — |
| 292 | smss.exe | — |
| 388, 476 | csrss.exe | — |
| 468 | wininit.exe | — |
| 532 | winlogon.exe | — |
| 604 | services.exe | — |
| 620 | lsass.exe | C:\Windows\system32\ |
| 640 | svchost.exe | -k LocalSystemNetworkRestricted -p -s NcbService |
| 728 | svchost.exe | -k DcomLaunch -p -s PlugPlay |
| 752 | svchost.exe | -k DcomLaunch -p |

**Analysis:** Nmap confirmed that UDP port 161 is open and returned the running processes through SNMP. Compared with the plain snmpwalk in Challenge 4, the Nmap script adds more detail: the process ID, the full path and the start parameters. The parameters for svchost.exe show which Windows service each one hosts, for example NcbService (Network Connection Broker) and PlugPlay under the DcomLaunch group. This gives an attacker a list of running services without logging in. lsass.exe, which handles login credentials, is also visible with its location.

**Security risk:** Knowing exact services and paths helps an attacker find vulnerable software, detect security tools such as antivirus, and choose targets such as lsass.exe for credential theft.

**Recommendation:** Disable SNMP if not needed, or use SNMPv3 with authentication and encryption, replace the default `public` community string, and allow SNMP only from trusted management hosts.

---

## Challenge 15 — DNS Zone Transfer

**Objective:** Test whether DNS servers allow a zone transfer (AXFR), which hands over every record in a domain.

**Attacker:** Kali Linux (192.168.89.128)
**Targets:** google.com (secure) and zonetransfer.me (a public domain intentionally misconfigured for training)

**Commands:**
```bash
dig axfr google.com @ns1.google.com
dig NS zonetransfer.me +short
dig axfr zonetransfer.me @nsztm1.digi.ninja
dig axfr zonetransfer.me @nsztm1.digi.ninja | grep -E "IN\s+A\s|XFR size"
dnsrecon -d zonetransfer.me -t axfr
```

### Part 1: Secure server (google.com)

![Transfer failed](challenge15a.png)

ns1.google.com returned only the SOA record (primary server ns1.google.com, admin dns-admin.google.com) and then `; Transfer failed.` The server refuses zone transfers, which is the secure configuration.

### Part 2: Misconfigured server (zonetransfer.me)

![Zone transfer records](challenge15b.png)
![Hostnames and dnsrecon](challenge15c.png)

The name servers are nsztm1.digi.ninja (81.4.108.41) and nsztm2.digi.ninja (5.196.105.10). The transfer from nsztm1 succeeded and returned **53 records** (3409 bytes).

| Hostname | IP address | What it reveals |
|---|---|---|
| zonetransfer.me / www | 167.172.5.31 | Public website |
| owa | 207.46.197.32 | Outlook Web Access (email login page) |
| vpn | 174.36.59.154 | VPN gateway |
| dc-office | 143.228.181.132 | Possible domain controller / office |
| canberra-office | 202.14.81.230 | Branch office location |
| office | 4.23.39.254 | Office network |
| email | 74.125.206.26 | Mail host |
| intns1 / intns2 | 81.4.108.41 / 5.196.105.10 | Internal name servers |
| home, asfdbbox, alltcpportsopen.firewall.test | 127.0.0.1 | Test and internal entries |

Other record types: 7 MX records (Google mail servers), TXT (Google site verification), DNSKEY, CERT and NS.

dnsrecon confirmed the result: it found both name servers, saw that 81.4.108.41 has TCP port 53 open, and reported "Zone Transfer was successful!!".

**Analysis:** A zone transfer is meant only for copying records between a domain's own DNS servers. google.com blocks it, so an outsider only gets the SOA header. zonetransfer.me allows anyone to request it, so one command revealed the full map of the domain: 53 records, including hostnames that would normally be hard to guess, such as `owa`, `vpn`, `dc-office` and `canberra-office`. These names point straight at high-value targets, such as the email login page and the VPN, and reveal office locations. Normal DNS lookups (Challenge 3) only answer for names you already know, while AXFR lists everything at once.

**Security risk:** An attacker gets a complete list of hosts and IP addresses without scanning, which makes it easy to choose targets for phishing, password attacks or exploits. Internal or test hosts listed in public DNS also reveal the network layout.

**Recommendation:** Allow zone transfers only to the domain's own secondary DNS servers (for example `allow-transfer { <secondary IP>; };` in BIND), use TSIG keys to authenticate transfers, and keep internal hostnames in a separate internal DNS zone.

---

## Challenge 16 — Version Detection

**Objective:** Identify the software and version running on each open port.

**Attacker:** Kali Linux (192.168.89.128)
**Target:** Metasploitable 2 (192.168.89.135)

**Command:**
```bash
nmap -sV 192.168.89.135 | tee nmap_sV.txt
```

**Result:** 23 open TCP ports and 977 closed, scanned in 12.12 seconds.

![Version detection](challenge16a.png)

**Versions requested by the lab sheet:**

| Service | Port | Version |
|---|---|---|
| FTP | 21 | vsftpd 2.3.4 |
| FTP | 2121 | ProFTPD 1.3.1 |
| SSH | 22 | OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0) |
| HTTP | 80 | Apache httpd 2.2.8 (Ubuntu) DAV/2 |
| HTTP | 8180 | Apache Tomcat/Coyote JSP engine 1.1 |
| SQL | 3306 | MySQL 5.0.51a-3ubuntu5 |
| SQL | 5432 | PostgreSQL DB 8.3.0 – 8.3.7 |

**Other services:**

| Port | Service | Version |
|---|---|---|
| 23 | telnet | Linux telnetd |
| 25 | smtp | Postfix smtpd |
| 53 | domain | ISC BIND 9.4.2 |
| 111 | rpcbind | 2 (RPC #100000) |
| 139, 445 | netbios-ssn | Samba smbd 3.X – 4.X (workgroup: WORKGROUP) |
| 512 | exec | netkit-rsh rexecd |
| 513 | login | (rlogin) |
| 514 | tcpwrapped | (rsh) |
| 1099 | java-rmi | GNU Classpath grmiregistry |
| 1524 | bindshell | Metasploitable root shell |
| 2049 | nfs | 2–4 (RPC #100003) |
| 5900 | vnc | VNC (protocol 3.3) |
| 6000 | X11 | (access denied) |
| 6667 | irc | UnrealIRCd |
| 8009 | ajp13 | Apache Jserv (Protocol v1.3) |

**Service info:** hosts metasploitable.localdomain and irc.Metasploitable.LAN; OS Unix/Linux (CPE: cpe:/o:linux:linux_kernel).

**Analysis:** Challenge 2 (`-F`) only checked 100 ports and guessed service names from the port number. Version detection checked 1,000 ports and asked each service directly, which found 5 more open ports (512, 1099, 1524, 6667, 8180) and corrected guesses such as port 2121, which is ProFTPD 1.3.1 and not "ccproxy-ftp". The results match earlier challenges: vsftpd 2.3.4 and ProFTPD 1.3.1 (Challenge 9), Postfix (Challenge 7) and Samba (Challenges 11 and 12). Almost every version is old. The most serious finding is port 1524, a "bindshell" that gives a root shell to anyone who connects, with no password. Other known risks include the vsftpd 2.3.4 backdoor (CVE-2011-2523), Samba 3.0.20 command injection (CVE-2007-2447) and plain-text services such as Telnet, rlogin, rsh and VNC.

**Security risk:** Exact versions let an attacker match services to public exploits in minutes, and the open bindshell gives full control of the machine immediately.

**Recommendation:** Close the bindshell on port 1524 at once, update or remove outdated services, disable Telnet, rexec, rlogin and rsh in favour of SSH, limit database, VNC and X11 ports to trusted hosts, and hide version information in service banners where possible.

---

## Challenge 17 — OS Detection

**Objective:** Identify the operating system of each target using Nmap's TCP/IP fingerprinting.

**Attacker:** Kali Linux (192.168.89.128)
**Targets:** Metasploitable 2 (192.168.89.135) and Windows 10 (192.168.89.134)

**Commands:**
```bash
sudo nmap -O 192.168.89.135
sudo nmap -O --osscan-guess 192.168.89.134
```

### Part 1: Metasploitable 2

![OS detection Metasploitable](challenge17a.png)

The scan was repeated at 05:27 and gave the same exact match, so the result is consistent:

![OS detection Metasploitable, repeat](challenge17a-rerun.png)

| Field | Value |
|---|---|
| Open ports | 23 open, 977 closed |
| Device type | general purpose |
| Running | Linux 2.6.X |
| OS CPE | cpe:/o:linux:linux_kernel:2.6 |
| OS details | Linux 2.6.9 – 2.6.33 |
| Network distance | 1 hop |
| Accuracy | Exact match (no percentage shown) |

### Part 2: Windows 10 (firewall on)

![OS detection Windows](challenge17b.png)

| Field | Value |
|---|---|
| Ports | All 1000 filtered (no response) |
| Result | Too many fingerprints match this host to give specific OS details |
| Network distance | 1 hop |
| MAC address | 00:0C:29:E0:7B:54 (VMware) |

### Part 3: Windows 10 (File and Printer Sharing enabled)

To test how the firewall affects OS detection, the "File and Printer Sharing" firewall rules were enabled on Windows, which opened ports 135, 139 and 445 (`Disable-NetFirewallRule -DisplayGroup "File and Printer Sharing"` closes them again):

```powershell
Enable-NetFirewallRule -DisplayGroup "File and Printer Sharing"
```

![Enabling File and Printer Sharing](challenge17-setup.png)

![OS detection Windows with open ports](challenge17c.png)

| Field | Value |
|---|---|
| Open ports | 135 (msrpc), 139 (netbios-ssn), 445 (microsoft-ds); 997 filtered |
| Warning | Results may be unreliable: no closed port found |
| Running (just guessing) | Microsoft Windows 10 / 11 / 2019 (97%) |

| Aggressive OS guess | Accuracy |
|---|---|
| Microsoft Windows 10 1803 | 97% |
| Microsoft Windows 10 1903 – 22H2 | 97% |
| Microsoft Windows 10 22H2 | 97% |
| Microsoft Windows 11 | 92% |
| Microsoft Windows 10 1909 | 91% |
| Microsoft Windows 10 1909 – 2004 | 91% |
| Microsoft Windows Server 2019 | 91% |
| Microsoft Windows 10 1809 | 91% |
| Microsoft Windows 10 20H2 | 88% |

**Analysis:** Nmap's OS detection sends special TCP, UDP and ICMP probes and compares the replies with its database of known systems. To work well it needs at least one open port and one closed port. Metasploitable has 23 open ports and 977 closed ports, so Nmap found an exact match: Linux kernel 2.6 (2.6.9 – 2.6.33). When the match is exact, Nmap shows "OS details" without a percentage, which is the most confident result. This confirms the Linux results from the TTL test (Challenge 5), the Samba and FTP banners (Challenges 9 and 11) and version detection (Challenge 16). On Windows 10, the firewall silently dropped all 1000 probes, so Nmap could not compare any replies and gave no OS guess. In Challenge 5, however, a simple ping still revealed Windows through TTL 128, so blocking ports alone does not completely hide the OS. With three open ports, Nmap could fingerprint Windows and correctly identified the family as Microsoft Windows, with up to 97% accuracy. The actual version, Windows 10 1909 (build 18363, from Challenge 4), appears in the list at 91%, below several other guesses at 97%. This shows that the accuracy percentage measures how closely the replies match Nmap's database, not the chance that a guess is correct.

**Security risk:** Knowing the exact OS and kernel version helps an attacker pick kernel exploits. Linux 2.6 is very old and has many known local privilege escalation vulnerabilities. Opening just a few ports was enough to reveal the Windows version family.

**Recommendation:** Upgrade the outdated Linux kernel, close unnecessary ports, and use a host firewall that drops unsolicited traffic, as Windows did. Blocking ICMP from untrusted networks also hides the TTL clue.

---

## Challenge 18 — Finger Enumeration

**Objective:** Check whether the Finger service reveals logged-in users.

**Attacker:** Kali Linux (192.168.89.128)
**Target:** Metasploitable 2 (192.168.89.135), port 79

**Commands:**
```bash
nmap -p79 192.168.89.135
finger @192.168.89.135
```

**Result:**

![Finger enumeration](challenge18a.png)

| Check | Result |
|---|---|
| Port 79 | closed (finger) |
| `finger @192.168.89.135` | finger: connect: Connection refused |

**Analysis:** Finger is an old service that, when enabled, lists the users logged in to a machine, along with their full names, login times and terminals, without any password. On Metasploitable 2, port 79 is closed and the finger client's connection was refused, so the service is disabled and no users were revealed through it. This matches the lab sheet's "service-disabled" outcome. Port 79 also did not appear in the version scan in Challenge 16. However, disabling Finger alone did not protect the user list, because the same usernames were still leaked through SMTP VRFY (Challenge 7) and SMB (Challenges 11 and 12).

**Security risk:** None from Finger on this target. On systems where it is enabled, Finger gives attackers valid usernames and activity times, which help with password guessing and social engineering.

**Recommendation:** Keep Finger disabled and port 79 blocked, and close the other user-enumeration paths found in this lab, such as SMTP VRFY and SMB null sessions.

---

## Challenge 19 — RPC Info

**Objective:** List the RPC services registered with the portmapper and the ports they use.

**Attacker:** Kali Linux (192.168.89.128)
**Target:** Metasploitable 2 (192.168.89.135), port 111

**Command:**
```bash
rpcinfo -p 192.168.89.135
```

**Result:**

![RPC info](challenge19a.png)

| Program | Service | Versions | Protocol | Port |
|---|---|---|---|---|
| 100000 | portmapper | 2 | tcp, udp | 111 |
| 100024 | status | 1 | udp / tcp | 39831 / 40958 |
| 100003 | nfs | 2, 3, 4 | tcp, udp | 2049 |
| 100021 | nlockmgr | 1, 3, 4 | udp / tcp | 56478 / 33801 |
| 100005 | mountd | 1, 2, 3 | udp / tcp | 54045 / 47981 |

**Analysis:** The portmapper on port 111 acts as a directory: it tells clients which port each RPC service is using. It answered without any login and listed five services. nfs uses the fixed port 2049, but status, nlockmgr and mountd use random high ports (for example, mountd on 54045/udp and 47981/tcp). These ports were not shown in the fast scan (Challenge 2) and may change after a reboot, so without rpcinfo an attacker would have to scan many ports to find them. This result explains Challenge 13: `showmount -e` asked the **mountd** service, which revealed that `/` is exported to everyone, and **nfs** on port 2049 then allowed the root filesystem to be mounted. nlockmgr and status support file locking for NFS. Several versions of each service are supported, including old NFS version 2.

**Security risk:** The portmapper gives an attacker a full map of RPC services and their hidden ports, which leads straight to the open NFS share. Older RPC and NFS versions have weak or no authentication.

**Recommendation:** Block port 111 and the RPC ports from untrusted networks, fix mountd and the other NFS services to set ports so they can be firewalled, disable NFS if it is not needed, and allow only NFS version 4 with proper authentication.

---

## Challenge 20 — DNSSEC Enumeration

**Objective:** Use NSEC records from DNSSEC-signed zones to discover DNS names without a zone transfer (NSEC walking).

**Attacker:** Kali Linux (192.168.89.128)
**Targets:** zonetransfer.me (nsztm1.digi.ninja) and the DNS root zone (a.root-servers.net)

**Commands:**
```bash
sudo nmap -sSU -p53 --script dns-nsec-enum --script-args dns-nsec-enum.domains=zonetransfer.me nsztm1.digi.ninja
dig +dnssec doesnotexist123.zonetransfer.me @nsztm1.digi.ninja
ldns-walk @a.root-servers.net . | head -30
sudo nmap -sU -p53 --script dns-nsec-enum --script-args dns-nsec-enum.domains=. a.root-servers.net | head -40
dig +dnssec dog0. @a.root-servers.net
```

### Part 1: zonetransfer.me

![Nmap NSEC zonetransfer.me](challenge20a.png)
![dig zonetransfer.me](challenge20b.png)

The Nmap script returned "No NSEC records found". A query for a name that does not exist returned NXDOMAIN with only an SOA record, and no NSEC, NSEC3 or RRSIG records. Although zonetransfer.me publishes a DNSKEY (seen in Challenge 15), its server does not return signed denial-of-existence records, so there is no chain to walk.

### Part 2: Root zone

![Automated walk attempts](challenge20c.png)
![NSEC disclosure](challenge20d.png)

The automated tools (ldns-walk and the Nmap dns-nsec-enum script) returned no results against a.root-servers.net, and Nmap reported port 53/udp as "open|filtered". The first manual dig query also timed out, which suggests the lab's VMware NAT network was dropping some of the many DNS queries these tools send. A manual query for the non-existent name `dog0.` succeeded on retry (NXDOMAIN, 284 ms):

| NSEC record | Meaning |
|---|---|
| `dog. NSEC domains. NS DS RRSIG NSEC` | `dog` and `domains` exist, with no names between them |
| `. NSEC aaa. NS SOA RRSIG NSEC DNSKEY ZONEMD` | The first name after the root is `aaa` |

Each NSEC record was signed with an RRSIG (algorithm 8, RSA/SHA-256).

**Analysis:** DNSSEC uses NSEC records to prove that a name does not exist. Each NSEC record names the existing entry before the gap and the next existing entry after it. A single query for one made-up name (`dog0.`) revealed three real names (`dog`, `domains` and `aaa`) that were never requested. By repeating this, asking each time for a name just after the last one found, an attacker can walk the whole chain and list every name in the zone, which is what ldns-walk and the Nmap script automate. This has a similar effect to the zone transfer in Challenge 15, but works even when AXFR is blocked. The root zone is public by design, so this disclosure is harmless there, but the same technique against a company domain would reveal internal hostnames. zonetransfer.me could not be walked because it does not return NSEC records.

**Security risk:** A domain signed with plain NSEC lets anyone list all of its hostnames, including ones meant to stay hidden, such as test, VPN or admin servers.

**Recommendation:** Sign zones with NSEC3, which stores hashed names instead of plain ones, preferably with online signing or "white lies" that return minimal NSEC answers, and keep sensitive internal hostnames out of public DNS.

---

# Section C — Advanced Enumeration

## Challenge 21 — Windapsearch LDAP

**Objective:** Use windapsearch with a normal domain account to list Active Directory groups and identify privileged groups and their members.

**Attacker:** Kali Linux (192.168.89.128)
**Target:** Samba Active Directory domain controller `lab.local` on Kali (192.168.89.128)

**Lab setup:** None of the existing targets is an Active Directory domain controller, so Samba was set up on Kali as an AD DC with the domain LAB.LOCAL (NetBIOS name LAB):

```bash
sudo samba-tool domain provision --realm=LAB.LOCAL --domain=LAB --server-role=dc --dns-backend=SAMBA_INTERNAL --adminpass='********'
sudo systemctl start samba-ad-dc
sudo samba-tool user create student '********'
```

A normal, unprivileged user `student` was created to act as a compromised low-level account. The setting `ldap server require strong auth = no` was added to `smb.conf` so windapsearch could log in with a simple password over LDAP.

**Troubleshooting before the domain existed:** the first attempt stopped slapd (which also uses port 389) and installed the packages, but the domain had not been provisioned yet. Samba refused to start ("Skipped due to 'exec-condition'"), creating the user failed because the domain database `sam.ldb` did not exist, and windapsearch could not contact an LDAP server. windapsearch itself was downloaded successfully at this stage.

![Samba not yet configured](challenge21-trouble1.png)
![User creation failed before provisioning](challenge21-trouble2.png)

**Provisioning the domain** fixed this:

![Provision command](challenge21-provision.png)
![Domain provisioned](challenge21a.png)

The provisioning created the `smb.conf` below (server role "active directory domain controller", realm LAB.LOCAL), and the domain controller was then started:

![Generated smb.conf](challenge21-smbconf.png)
![Samba AD DC running](challenge21-running.png)

**Commands:**
```bash
git clone https://github.com/ropnop/windapsearch.git
cd windapsearch
python3 windapsearch.py -d lab.local --dc-ip 192.168.89.128 -u 'LAB\student' -p '********' --groups
python3 windapsearch.py -d lab.local --dc-ip 192.168.89.128 -u 'LAB\student' -p '********' --da
```

### Part 1: All groups

![All groups](challenge21b.png)
![Privileged groups](challenge21c.png)

windapsearch found the base DN `DC=lab,DC=local`, logged in as `LAB\student`, and listed **38 groups**.

| Group | Location | Why it matters |
|---|---|---|
| Domain Admins | CN=Users,DC=lab,DC=local | Full control of the domain |
| Enterprise Admins | CN=Users,DC=lab,DC=local | Full control of every domain in the forest |
| Schema Admins | CN=Users,DC=lab,DC=local | Can change the AD schema |
| Domain Users | CN=Users,DC=lab,DC=local | All normal user accounts |

Other groups included Account Operators, Print Operators, Domain Computers, RAS and IAS Servers, and Allowed RODC Password Replication Group.

### Part 2: Domain Admins members

![Domain Admins](challenge21d.png)

| Group | Members found |
|---|---|
| Domain Admins | Administrator |

**Analysis:** By default, any authenticated user in Active Directory can read most of the directory. A normal account with no special rights (`student`) was enough to list all 38 groups and see who belongs to the most powerful ones. Domain Admins, Enterprise Admins and Schema Admins together hold full control of the domain, and the `--da` search showed that the only Domain Admin is **Administrator**. An attacker who compromises any ordinary account can therefore immediately learn which account to target next. This builds on Challenge 6: there, anonymous LDAP revealed the directory without any login, and here one low-privilege login reveals the full privileged group structure of a real AD domain.

**Security risk:** Knowing the privileged groups and their members lets an attacker focus on a few high-value accounts, for example through password spraying, phishing or credential theft from machines where admins log in.

**Recommendation:** Keep privileged groups as small as possible, use separate admin accounts that are only used on secure systems, rename or monitor the built-in Administrator account, restrict which users can read sensitive attributes, require LDAP signing and LDAPS instead of simple binds, and alert on large LDAP enumeration queries.

---

## Challenge 22 — Correlation Table

**Objective:** Combine the usernames and groups found by different enumeration methods into one table, to see which accounts were confirmed by more than one source.

**Sources used:** SMB (Nmap NSE, Challenge 11), SMB (enum4linux, Challenge 12), SMTP VRFY (Challenge 7), LDAP (ldapsearch, Challenge 6), Active Directory LDAP (windapsearch, Challenge 21) and SNMP (snmpwalk, Windows).

**Command (new, for the SNMP source):**
```bash
snmpwalk -v1 -c public 192.168.89.134 1.3.6.1.4.1.77.1.2.25
```

![SNMP user accounts](challenge22a.png)

### Table 1: Findings by source

| Source | Target | Username | Group | Notes |
|---|---|---|---|---|
| SMB | Metasploitable | root | — | smb-enum-users (RID 1000) and enum4linux (rid 0x3e8) |
| SMB | Metasploitable | msfadmin | — | enum4linux (rid 0xbb8) |
| SMB | Metasploitable | user | — | smb-enum-users: the only account marked enabled (RID 3002) |
| SMB | Metasploitable | service | — | smb-enum-users (RID 3004) and enum4linux |
| SMB | Metasploitable | postgres | — | Full name "PostgreSQL administrator" |
| SMB | Metasploitable | (group) | Domain Admins, Domain Users | enum4linux group list (RIDs 512, 513) |
| SMTP | Metasploitable | root | — | VRFY returned 252 (exists) |
| SMTP | Metasploitable | msfadmin | — | VRFY returned 252 (exists) |
| SMTP | Metasploitable | fakeuser123 | — | VRFY returned 550 (does not exist), used as a control |
| LDAP | OpenLDAP (Kali) | ali | Domain Admins | Anonymous ldapsearch; "IT Administrator" |
| LDAP | OpenLDAP (Kali) | siti | — | Anonymous ldapsearch; "HR Officer" |
| AD LDAP | Samba AD (lab.local) | Administrator | Domain Admins | windapsearch `--da` |
| AD LDAP | Samba AD (lab.local) | student | Domain Users | Low-privilege account used to log in |
| SNMP | Windows 10 | marya | — | LanMan user list; the only personal account |
| SNMP | Windows 10 | Administrator | — | Built-in admin account |
| SNMP | Windows 10 | Guest | — | Built-in guest account |
| SNMP | Windows 10 | DefaultAccount | — | Built-in system account |
| SNMP | Windows 10 | WDAGUtilityAccount | — | Built-in account for Windows Defender Application Guard |

### Table 2: Accounts confirmed by more than one source

| Username | Target | SMB (Nmap) | SMB (enum4linux) | SMTP VRFY | Confidence |
|---|---|---|---|---|---|
| root | Metasploitable | ✓ | ✓ | ✓ | High (3 sources) |
| msfadmin | Metasploitable | — | ✓ | ✓ | High (2 sources) |
| user | Metasploitable | ✓ | ✓ | — | High (2 sources) |
| service | Metasploitable | ✓ | ✓ | — | High (2 sources) |
| postgres | Metasploitable | ✓ | ✓ | — | High (2 sources) |

**Analysis:** Six sources were merged, three more than the minimum. On Metasploitable, the same accounts appeared through different services: root was confirmed by Nmap SMB, enum4linux and SMTP VRFY, and msfadmin by enum4linux and SMTP. When two unrelated services report the same name, the account is almost certainly real, so these become the best targets for password attacks. SMTP also proved useful as a check: the made-up name fakeuser123 was rejected, which shows the VRFY results are reliable. The LDAP and AD sources added what the other services could not: **group membership**. ali (OpenLDAP) and Administrator (Samba AD) are both in Domain Admins, which marks them as the highest-value accounts. SNMP added a sixth source on a different target: with only the community string `public`, the Windows 10 machine listed all five local accounts. Four are built-in Windows accounts, so the only personal account, **marya**, is the obvious target. Each OID also contains the username encoded as decimal ASCII codes (for example, 109.97.114.121.97 spells "marya"). Combining the sources gives an attacker both a list of valid usernames and the knowledge of which ones hold admin rights.

**Security risk:** Each service on its own leaks only part of the picture, but together they produce a confirmed, prioritized target list. Closing only one leak, such as Finger in Challenge 18, does not protect the accounts while other services still reveal them.

**Recommendation:** Close every user-enumeration path: disable SMTP VRFY, block SMB null sessions, require authentication for LDAP, and restrict or disable SNMP. Monitor and limit failed logins for the high-value accounts identified here.

---

## Challenge 23 — DNS Cache Snooping

**Objective:** Find out which domains a DNS server has recently looked up by checking its cache, without causing a new lookup.

**Attacker:** Kali Linux (192.168.89.128)
**Target:** Metasploitable 2 DNS server (192.168.89.135), ISC BIND 9.4.2 on port 53

**Commands:**
```bash
dig google.com @192.168.89.135 +norecurse
dig google.com @192.168.89.135
dig google.com @192.168.89.135 +norecurse
```

**Snooping logic:** A normal DNS query sets the "recursion desired" (rd) flag, which tells the server to look the name up on the internet if it does not know it. With `+norecurse`, that flag is removed, so the server may answer **only from its cache**. If the cache holds the name, an IP address comes back, which proves someone recently looked it up through this server. If not, the server returns no answer. By testing a list of domains this way, an attacker can learn which sites the server's users visit, without generating any new lookups that might be noticed.

### Step 1: Before the lookup

![Not cached](challenge23a.png)

At 06:05:57, `+norecurse` returned `status: NOERROR`, `ANSWER: 0`, and only the 13 root servers in the AUTHORITY section. The server had no cached record for google.com and could only point to the root servers (a referral), so google.com was **not cached**. The lab sheet describes this result as NXDOMAIN; in practice BIND replies with NOERROR and an empty answer, which means the same thing for snooping.

### Step 2: A normal lookup (simulated user)

![Normal lookup](challenge23b.png)

At 06:06:02, a normal recursive query returned 6 A records (173.194.41.100, .101, .102, .113, .138, .139) with **TTL 300**, taking **364 ms** because the server had to ask Google's name servers. The `ra` flag shows that the server offers recursion to anyone, so it is an open resolver.

### Step 3: Snooping after the lookup

![Cached](challenge23c.png)

At 06:06:43, the same `+norecurse` query returned all 6 addresses with **TTL 259**, in only **4 ms**.

| Evidence | Step 2 (fresh lookup) | Step 3 (snoop) |
|---|---|---|
| Answer | 6 A records | Same 6 A records |
| TTL | 300 | 259 |
| Query time | 364 ms | 4 ms |

**Analysis:** The record was in the cache. Three pieces of evidence confirm it. First, the server answered even though recursion was not allowed. Second, the TTL had dropped from 300 to 259, a difference of exactly 41 seconds, which matches the time between the two queries (06:06:02 to 06:06:43). A fresh lookup would have started at 300 again. Third, the reply took 4 ms instead of 364 ms because no internet lookup happened. The TTL also tells an attacker roughly **when** the site was visited: 41 seconds earlier. In a real network, this could reveal which websites, cloud services or security vendors an organization uses. The server is also an open resolver, which allows anyone to use it and adds a DDoS amplification risk.

**Security risk:** Attackers can track users' browsing activity through a shared DNS server and use it to plan phishing (for example, faking a bank the company actually uses). An open resolver can also be abused in DNS amplification attacks.

**Recommendation:** Restrict recursion and cache access to internal clients only (`allow-recursion` and `allow-query-cache` in BIND), refuse `+norecurse` queries from outside the network, and update BIND 9.4.2.

---

## Challenge 24 — Wireshark OS Detection

**Objective:** Capture the target's TCP SYN/ACK reply in Wireshark and identify its operating system from the TTL, window size and TCP options (passive OS fingerprinting).

**Attacker:** Kali Linux (192.168.89.128), Wireshark 4.6.6 on eth0
**Target:** Metasploitable 2 (192.168.89.135)

**Steps:**
1. Started Wireshark with `sudo wireshark &` and began a capture on eth0.

![Wireshark interface selection](challenge24-start.png)

2. Opened a TCP connection to the FTP port with `nc 192.168.89.135 21`, which made the target reply with a SYN/ACK (and the vsFTPd 2.3.4 banner).

![Capture started and nc connection](challenge24-nc.png)

3. Applied this display filter to show only the target's SYN/ACK:
```
ip.src == 192.168.89.135 && tcp.flags.syn == 1 && tcp.flags.ack == 1
```

**Result:**

![SYN/ACK filtered](challenge24a.png)
![Packet details](challenge24b.png)

The filter matched 1 of 200 captured packets: frame 135, 192.168.89.135 → 192.168.89.128, `21 → 39050 [SYN, ACK]`, 74 bytes.

The values below were read from the packet bytes and the status bar in the packet window: the TTL is byte `40` (hex) = **64** in the IP header (offset 0x16), the TCP flags byte is `12` = SYN + ACK, the window field is `16 a0` (hex) = **5792**, and the status bar lists `MSS=1460 SACK_PERM TSval=... WS=32`.

| Field | Value | Meaning |
|---|---|---|
| TCP flags | 0x012 (SYN, ACK) | Target accepted the connection |
| TTL | 64 | Linux / Unix default |
| Window size | 5792 | Linux 2.6 initial window with timestamps |
| MSS | 1460 | Standard Ethernet segment size |
| TCP options | MSS, SACK_PERM, Timestamps, Window scale (WS=32) | Linux option set |
| Source MAC | 00:0c:29:68:1e:31 (VMware) | Virtual machine |

**Analysis:** Each operating system builds its SYN/ACK reply slightly differently, so one packet can reveal the OS without sending any extra probes. The TTL of 64 points to Linux/Unix, as in Challenge 5; Windows uses 128. The window size of 5792 is a known Linux 2.6 value. Linux 2.6 sets its first window to four times the usable segment size: without timestamps this is 4 × 1460 = 5840 (the lab sheet's example), but this target also sent the Timestamps option, which uses 12 bytes per segment, giving 4 × 1448 = 5792. The option set (MSS, SACK permitted, Timestamps, window scaling) also matches a Linux TCP stack. Together these values identify Linux kernel 2.6, which agrees with Nmap's active scan in Challenge 17 (Linux 2.6.9 – 2.6.33). Unlike Nmap, this method is passive: it only watches normal traffic, so the target cannot notice it.

**Security risk:** Anyone who can see network traffic can fingerprint operating systems silently, with no scan to detect, and use the result to choose exploits, such as old Linux 2.6 kernel vulnerabilities.

**Recommendation:** Keep the kernel updated so the fingerprint no longer points to a vulnerable version, use network segmentation and encryption to limit who can capture traffic, and consider a scrubbing firewall that normalizes TTL and TCP options at the network edge.

---

## Challenge 25 — IKE Scan VPN Fingerprinting

**Objective:** Use ike-scan to detect an IPsec VPN server and identify its IKE version and cryptographic settings.

**Attacker:** Kali Linux (192.168.89.128)
**Targets:** Metasploitable 2 (192.168.89.135) and a strongSwan VPN server on Kali (192.168.89.128, UDP 500)

### Part 1: Metasploitable 2

```bash
sudo ike-scan 192.168.89.135
```

![No VPN on Metasploitable](challenge25a.png)

Result: `0 returned handshake; 0 returned notify`. Metasploitable 2 does not run an IPsec VPN.

### Part 2: Lab VPN setup

A strongSwan IPsec VPN was installed on Kali (`sudo apt install -y strongswan-swanctl charon-systemd strongswan libstrongswan-standard-plugins`). The first attempt to load it found no configuration file:

![First load attempt](challenge25-firsttry.png)

The configuration `/etc/swanctl/conf.d/lab.conf` was then created with pre-shared key (PSK) authentication and AES-128/SHA1/modp1024:

![VPN configuration](challenge25-config.png)

It was loaded with `swanctl --load-all` and listed with `swanctl --list-conns`. The plugin warnings come from the `swanctl` command-line tool, not the VPN daemon. Later the version was changed to IKEv2 and the proposal list was widened (see Part 3):

![VPN listening on UDP 500](challenge25b.png)

### Part 3: Fingerprinting with ike-scan

**Commands:**
```bash
sudo ike-scan --sport=0 --trans=7/128,2,1,2 192.168.89.128
sudo ike-scan --sport=0 --ikev2 --trans=12/128,2,2,2 192.168.89.128
sudo ike-scan --sport=0 --ikev2 192.168.89.128
```
`--sport=0` makes ike-scan use a random source port, because the VPN server already uses UDP 500 on the same machine.

![IKEv1 probe: INVALID_MAJOR_VERSION](challenge25c.png)
![Switch to IKEv2 and NO_PROPOSAL_CHOSEN](challenge25c2.png)

The server's proposal list was widened (`proposals = aes128-aes256-3des-sha1-sha256-md5-modp1024-modp1536-modp2048`) and reloaded ("successfully loaded 1 connections"):

![Proposals widened and connection reloaded](challenge25-load.png)

ike-scan's default IKEv2 offer then completed the handshake:

![IKEv2 handshake](challenge25d.png)

| Probe | Server reply | What it reveals |
|---|---|---|
| IKEv1 Main Mode (AES-128/SHA1/PSK/group 2) | Notify 5: INVALID_MAJOR_VERSION, IKEv2 header | The server does not support IKEv1, only IKEv2 |
| IKEv2, proposal not supported | Notify 14: NO_PROPOSAL_CHOSEN | The server rejects algorithms it does not allow |
| IKEv2, ike-scan default proposals | SA_INIT Handshake returned | The server's chosen algorithms (below) |

**Negotiated IKE SA:**

| Setting | Value |
|---|---|
| IKE version | IKEv2 |
| Encryption | AES-CBC, 128-bit key |
| Integrity (hash) | HMAC-SHA1-96 |
| PRF | HMAC-SHA1 |
| DH group | Group 2 (modp1024) |
| Key exchange payload | 132 bytes (consistent with a 1024-bit DH key) |
| Nonce | 32 bytes |

**Analysis:** ike-scan sends IKE handshake packets to UDP port 500 and studies the replies. Even the error replies were useful. The IKEv1 probe was answered with INVALID_MAJOR_VERSION in an IKEv2 header, which shows that the server is IKEv2-only. A proposal the server did not accept got NO_PROPOSAL_CHOSEN, so an attacker can test algorithm combinations one by one to map exactly what a VPN allows. The successful handshake showed the server picked **AES-128**, **SHA1** and **DH group 2 (1024-bit)**. SHA1 and 1024-bit Diffie-Hellman are considered weak today. The lab sheet's "Authentication Type (PSK/RSA)" cannot be seen in an IKEv2 SA_INIT exchange, because IKEv2 only sends authentication details in the next, encrypted step (IKE_AUTH). In IKEv1, especially Aggressive Mode, the authentication method is visible and a PSK hash can even be captured and cracked offline. The lab VPN does use PSK, which is a further weakness if the key is short. ike-scan identified two of the three items on the lab sheet (hash and encryption) plus the IKE version and DH group.

**Security risk:** An exposed VPN reveals that a remote-access gateway exists and which cryptography it accepts. Weak settings such as SHA1, modp1024 or IKEv1 Aggressive Mode with PSK can let attackers break or brute-force the VPN.

**Recommendation:** Use IKEv2 only, allow strong algorithms only (AES-256-GCM, SHA-256 or better, DH group 14+ or ECP groups), use certificate (RSA/ECDSA) authentication instead of PSK, disable IKEv1 Aggressive Mode, and limit UDP 500/4500 to known peers where possible.

---

## Challenge 26 — Full Enumeration Profile

**Objective:** Combine all enumeration results into one profile of the target environment.

**Main target:** Metasploitable 2 — 192.168.89.135 (MAC 00:0C:29:68:1E:31, VMware)
**Other hosts:** Windows 10 — 192.168.89.134 (DESKTOP-BRFTOCP); Kali lab services — 192.168.89.128
**Network:** 192.168.89.0/24 (VMware NAT, gateway/DNS 192.168.89.2)

**Commands (fresh profile scan):**
```bash
sudo nmap -sV -O 192.168.89.135
smbclient -L //192.168.89.135 -N --option='client min protocol=NT1'
dig google.com @192.168.89.135
dig google.com @192.168.89.135 +norecurse
python3 windapsearch.py -d lab.local --dc-ip 192.168.89.128 -u 'LAB\student' -p '********' --da
showmount -e 192.168.89.135
snmpwalk -v1 -c public 192.168.89.134 1.3.6.1.2.1.1
ntpq -pn
rpcinfo -p 192.168.89.135
```

| Screenshot | Sections covered |
|---|---|
| ![Ports, OS and versions](challenge26a.png) | 1. Open ports, 2. OS fingerprint, 3. Service versions |
| ![SMB shares](challenge26b.png) | 4. SMB users/shares |
| ![DNS resolver and cache](challenge26c.png) | 5. DNS architecture |
| ![NTP and RPC](challenge26d.png) | 9. NTP topology, 10. RPC services |
| ![LDAP, NFS and SNMP](challenge26e.png) | 6. LDAP users/groups, 7. NFS exports, 8. SNMP info |
| ![LDAP, NFS and SNMP, first run](challenge26e-first.png) | Same as above, run 3 minutes earlier (SNMP uptime 3:35:05 vs 3:38:29) |

### 1. Open ports
*Source: Challenges 2 and 16, confirmed by the profile scan (26a)*

23 open TCP ports out of 1000 scanned on Metasploitable:

| Category | Ports |
|---|---|
| File transfer / sharing | 21, 139, 445, 2049, 2121 |
| Remote access | 22, 23, 512, 513, 514, 1524, 5900, 6000 |
| Web | 80, 8009, 8180 |
| Database | 3306, 5432 |
| Mail, DNS, RPC, other | 25, 53, 111, 1099, 6667 |

Windows 10: all 1000 TCP ports filtered by the firewall (Challenge 17), UDP 161 open after SNMP was enabled (Challenge 4).

### 2. OS fingerprint
*Source: Challenges 5, 17, 24, 27*

| Method | Metasploitable 2 | Windows 10 |
|---|---|---|
| Ping TTL (Ch 5) | 64 → Linux/Unix | 128 → Windows |
| Nmap -O (Ch 17) | Linux 2.6.9 – 2.6.33 (exact match) | Windows 10/11/2019 (97%), firewall partly open |
| Wireshark SYN/ACK (Ch 24) | TTL 64, window 5792 → Linux 2.6 | — |
| Nmap -6 -O (Ch 27) | Linux 2.6.18 – 2.6.34 | — |
| Banners (Ch 7, 9, 11) | Ubuntu / Debian, Samba 3.0.20-Debian | Windows Version 6.3, build 18363 (SNMP, Ch 4) |

### 3. Service versions
*Source: Challenges 9 and 16*

| Port | Service | Version |
|---|---|---|
| 21 | FTP | vsftpd 2.3.4 (known backdoor, CVE-2011-2523) |
| 22 | SSH | OpenSSH 4.7p1 Debian 8ubuntu1 |
| 25 | SMTP | Postfix smtpd |
| 53 | DNS | ISC BIND 9.4.2 |
| 80 | HTTP | Apache httpd 2.2.8 (Ubuntu) DAV/2 |
| 139/445 | SMB | Samba 3.0.20-Debian |
| 1524 | bindshell | Metasploitable root shell (no password) |
| 2121 | FTP | ProFTPD 1.3.1 |
| 3306 | MySQL | 5.0.51a-3ubuntu5 |
| 5432 | PostgreSQL | 8.3.0 – 8.3.7 |
| 6667 | IRC | UnrealIRCd |
| 8180 | HTTP | Apache Tomcat/Coyote JSP engine 1.1 |

### 4. SMB users and shares
*Source: Challenges 1, 11, 12, 30*

- **NetBIOS:** METASPLOITABLE, workgroup WORKGROUP, master browser, file server service <20>
- **Null session / guest:** allowed — "Anonymous login successful"; only the outdated SMB1 protocol is supported
- **Users:** 35 accounts, including root, msfadmin, user, service and postgres
- **Groups:** Domain Admins (RID 512), Domain Users (RID 513)
- **Shares:** print$, tmp ("oh noes!", readable anonymously), opt, IPC$, ADMIN$
- **Password policy:** minimum length 5

### 5. DNS architecture
*Source: Challenges 3, 15, 20, 23*

| Item | Finding |
|---|---|
| Lab resolver | VMware NAT DNS 192.168.89.2 (used by Kali) |
| Metasploitable DNS | BIND 9.4.2 on port 53, **open recursive resolver**; cache snooping worked (google.com TTL 300 → 259 in Ch 23; in the profile scan, `+norecurse` again returned the cached address 172.217.25.78) |
| Public DNS records (google.com) | A, AAAA, MX (smtp.google.com), NS, SOA, TXT, CAA |
| Zone transfer | Blocked on google.com; allowed on zonetransfer.me (53 records, hosts such as owa, vpn, dc-office) |
| DNSSEC | Root zone NSEC records disclosed real names (dog, domains, aaa); zonetransfer.me returns no NSEC |

### 6. LDAP users and groups
*Source: Challenges 6 and 21*

| Directory | Access | Users | Privileged groups |
|---|---|---|---|
| OpenLDAP, dc=example,dc=com | Anonymous bind | ali (IT Administrator), siti (HR Officer) | Domain Admins: ali |
| Samba AD, lab.local | Low-privilege login (student) | Administrator, student | Domain Admins: Administrator; also Enterprise Admins, Schema Admins, Domain Users (38 groups) |

Metasploitable 2 itself runs no LDAP service (port 389 closed).

### 7. NFS exports
*Source: Challenge 13*

- Export: **`/` shared with `*`** — the whole root filesystem, open to any host
- Mount test: mounted read-only from Kali and listed bin, etc, home, root, var and more

### 8. SNMP info
*Source: Challenges 4, 14, 22*

- Metasploitable: UDP 161 closed (no SNMP)
- Windows 10, community `public`:
  - sysDescr: Windows Version 6.3 (Build 18363), Intel64
  - sysName: DESKTOP-BRFTOCP
  - Network interfaces: Intel 82574L (VMware), loopback, tunnel adapters
  - Processes: System, lsass.exe, svchost.exe (with service names such as PlugPlay and NcbService)
  - User accounts: marya, Administrator, Guest, DefaultAccount, WDAGUtilityAccount

### 9. NTP topology
*Source: Challenges 8 and 28*

- Metasploitable: UDP 123 closed (no NTP)
- Kali ntpsec server (stratum 3) → server1.kamon.la / 111.90.158.134 (stratum 2) → 43.216.110.218 (stratum 1), as traced in Challenge 28
- After a restart for the profile scan, ntpsec selected a different stratum 2 peer, 168.107.89.98 (refid 203.123.48.1), with backups 87.76.160.138, 103.26.47.197 and 47.254.196.78. Pool-based NTP changes peers over time, so the topology is not fixed
- Backup peers include time.unisza.edu.my and other regional servers
- Remote ntpq queries timed out; peer list readable only from the server itself

### 10. RPC services
*Source: Challenge 19*

| Program | Service | Port(s) |
|---|---|---|
| 100000 | portmapper | 111 |
| 100003 | nfs | 2049 |
| 100005 | mountd | 54045/udp, 47981/tcp |
| 100021 | nlockmgr | 56478/udp, 33801/tcp |
| 100024 | status | 39831/udp, 40958/tcp |

### Risk summary

| Priority | Finding | Challenge |
|---|---|---|
| Critical | Root shell on port 1524 with no password | 16 |
| Critical | Whole filesystem exported over NFS to everyone | 13 |
| Critical | vsftpd 2.3.4 and Samba 3.0.20 with known remote exploits | 9, 11, 16 |
| High | SMB null session leaks 35 users, shares and password policy | 12, 30 |
| High | Usernames confirmed through SMTP VRFY and RCPT | 7, 29 |
| High | Open recursive DNS resolver with cache snooping | 23 |
| Medium | Anonymous FTP login | 10 |
| Medium | Plain-text services: Telnet, rlogin, rsh, FTP, VNC | 2, 16 |
| Medium | Services reachable over IPv6, which is often unfiltered | 27 |
| Medium | SNMP `public` on Windows leaks users and processes | 4, 14, 22 |

**Conclusion:** Metasploitable 2 is an old Ubuntu Linux system (kernel 2.6) running 23 network services, almost all of them outdated. Without any credentials, enumeration produced a full map of the host: its OS, every service version, 35 usernames confirmed from several sources, the SMB shares, an NFS export of the entire filesystem, and the RPC services behind it. Several findings, such as the open root shell and the NFS export, would give an attacker full control immediately.

---

## Challenge 27 — IPv6 Discovery

**Objective:** Discover hosts' IPv6 addresses on the local network, then scan the target over IPv6 for its OS and open services.

**Attacker:** Kali Linux (192.168.89.128 / fe80::20c:29ff:fe58:306e)
**Target:** Metasploitable 2 (192.168.89.135)

### Part 1: Finding the IPv6 address

**Commands:**
```bash
ping -6 -c 3 ff02::1%eth0
ip -6 neigh show dev eth0
```

![IPv6 discovery](challenge27a.png)

| IPv6 address | MAC address | Host |
|---|---|---|
| fe80::20c:29ff:fe58:306e | 00:0c:29:58:30:6e | Kali (attacker) |
| fe80::20c:29ff:fe68:1e31 | 00:0c:29:68:1e:31 | Metasploitable 2 (REACHABLE) |

The ping to `ff02::1`, the all-nodes multicast address, was answered by two hosts (3 packets sent, 3 received plus 2 duplicates). The neighbour table linked fe80::20c:29ff:fe68:1e31 to Metasploitable's MAC address. Windows 10 did not reply, because its firewall blocks inbound ICMPv6 echo requests.

### Part 2: OS and service scan over IPv6

**Commands:**
```bash
sudo nmap -6 -O fe80::20c:29ff:fe68:1e31%eth0
sudo nmap -6 -sV fe80::20c:29ff:fe68:1e31%eth0
```

![IPv6 OS detection](challenge27b.png)
![IPv6 version detection](challenge27c.png)

| Field | Result |
|---|---|
| IPv6 address | fe80::20c:29ff:fe68:1e31 (link-local) |
| OS | Linux 2.6.X; OS details: Linux 2.6.18 – 2.6.34 |
| Network distance | 1 hop |
| Open ports | 4 open, 996 closed |

| Port | Service | Version | Also open on IPv4? |
|---|---|---|---|
| 22/tcp | ssh | OpenSSH 4.7p1 Debian 8ubuntu1 | Yes |
| 53/tcp | domain | ISC BIND 9.4.2 | Yes |
| 2121/tcp | ftp | ProFTPD 1.3.1 | Yes |
| 5432/tcp | postgresql | PostgreSQL DB 8.3.0 – 8.3.7 | Yes |

**Analysis:** IPv6 is enabled on Metasploitable 2 even though the lab network was only set up for IPv4. Every IPv6 interface gets a link-local address starting with fe80:: automatically, and one multicast ping was enough to find it without scanning. The address also follows the EUI-64 format: the interface ID `20c:29ff:fe68:1e31` is built directly from the MAC address 00:0c:29:68:1e:31 (with `ff:fe` inserted in the middle), so it reveals the hardware vendor (VMware) and can be predicted from the MAC. Over IPv6, Nmap's OS detection again identified Linux kernel 2.6, matching Challenges 17 and 24. Only 4 of the 23 IPv4 services listen on IPv6: SSH, DNS (BIND), ProFTPD and PostgreSQL, the services that bind to all addresses. This matches Challenge 9, where the ProFTPD banner showed an `::ffff:` IPv6-mapped address. The other services, such as vsftpd, Samba, NFS and the 1524 bindshell, are IPv4-only.

**Security risk:** IPv6 is often forgotten in firewall rules and monitoring. If only IPv4 is filtered, an attacker can still reach SSH, DNS, ProFTPD 1.3.1 and PostgreSQL over IPv6. EUI-64 addresses also make hosts easier to identify and track.

**Recommendation:** Disable IPv6 if it is not used, or apply the same firewall rules to IPv6 as to IPv4 (ip6tables), monitor IPv6 traffic, use privacy or stable-random interface IDs instead of EUI-64, and restrict services to the addresses they actually need.

---

## Challenge 28 — NTP Trace

**Objective:** Trace the chain of NTP servers from the local time server up to its stratum 1 source.

**Attacker / NTP server:** Kali Linux (192.168.89.128), ntpsec 1.2.5
(Metasploitable 2 does not run NTP; see Challenge 8.)

**Commands:**
```bash
ntpq -p
ntptrace localhost
ntpq -pn
ntpdig 111.90.158.134
ntpdig 43.216.110.218
```

### Step 1: Local server and its selected peer

![ntpq peers](challenge28a.png)

| Peer | Refid | Stratum | Reach | Status |
|---|---|---|---|---|
| server1.kamon.la | 43.216.110.218 | 2 | 377 | `*` selected |
| ntp1.webkevlar.net | 111.90.158.134 | 2 | 377 | `+` candidate |
| mx.nnt25.io.vn | 203.123.48.1 | 2 | 377 | `+` candidate |
| time.unisza.edu.my | 185.125.190.122 | 3 | 377 | `+` candidate |

The `refid` column shows each peer's own upstream source, which gives the next hop of the chain.

### Step 2: ntptrace

![ntptrace](challenge28b.png)

`ntptrace localhost` returned `localhost: stratum 3, offset 0.009502, synch distance 0.034903` and could not continue. ntptrace follows the chain by sending NTP control (mode 6) queries to each server, and public internet time servers block these queries, so the trace stopped after the first hop.

### Step 3: Manual trace with ntpdig

ntpdig sends a normal time request (SNTP), which public servers do answer, and the reply includes each server's stratum. It was installed when first used, then queried the stratum 1 source (the selected peer's refid):

![ntpdig on the stratum 1 source](challenge28c.png)

Querying the selected peer by name failed, because `server1.kamon.la` is a reverse-DNS name with no forward record:

![Name lookup failed](challenge28-lookupfail.png)

`ntpq -pn` showed the peer's numeric address (111.90.158.134) on the `*` line:

![ntpq numeric view](challenge28-numeric.png)

ntpdig then confirmed it as stratum 2:

![ntpdig on the stratum 2 peer](challenge28d.png)

| Server | Result | Stratum |
|---|---|---|
| server1.kamon.la (111.90.158.134) | offset +0.016997 ± 0.026040, s2 no-leap | 2 |
| 43.216.110.218 | offset +0.026033 ± 0.034495, s1 no-leap | 1 |

### Trace result

```
Kali ntpsec — localhost (stratum 3)
 → server1.kamon.la — 111.90.158.134 (stratum 2)
   → 43.216.110.218 (stratum 1, primary reference clock)
```

**Analysis:** NTP is organized in layers called strata. A stratum 1 server is connected directly to a reference clock such as GPS or an atomic clock, a stratum 2 server syncs from a stratum 1 server, and so on. The trace shows Kali at stratum 3, syncing from server1.kamon.la at stratum 2, which syncs from 43.216.110.218 at stratum 1, the source of time for this network. The automatic tool, ntptrace, stopped at the first hop because modern public servers refuse NTP control queries, which is the secure configuration. Combining `ntpq` (to read each hop's refid) with `ntpdig` (to confirm the next server's stratum) still rebuilt the full chain. The reach value of 377 shows that the link to the selected peer was fully healthy (8 of 8 recent polls succeeded). The name server1.kamon.la could not be resolved by ntpdig, because ntpq displays reverse-DNS (PTR) names that do not always have a forward record. Running `ntpq -pn` showed the numeric address 111.90.158.134 instead. The numeric view also showed that another peer, 111.90.158.16, uses 111.90.158.134 as its refid, so several servers in this region share the same upstream source.

**Security risk:** Knowing a network's exact time sources tells an attacker which servers to target for time-based attacks. If an attacker can spoof or control an upstream server, shifted time can break certificate checks, Kerberos authentication and log timelines. Servers that answer mode 6 queries also leak configuration and can be abused for traffic amplification.

**Recommendation:** Block NTP control (mode 6) queries from outside, as the public servers here already do (`restrict default noquery`); use several trusted upstream servers so one bad source is outvoted; enable NTS (Network Time Security) authentication where supported; and allow UDP 123 only to approved time servers.

---

## Challenge 29 — SMTP Enumeration via Nmap

**Objective:** Use Nmap's SMTP scripts to find valid usernames on the mail server and test whether it is an open relay.

**Attacker:** Kali Linux (192.168.89.128)
**Target:** Metasploitable 2 (192.168.89.135), port 25 (Postfix)

### Part 1: Username enumeration

**Commands:**
```bash
nmap -p25 --script=smtp-enum-users 192.168.89.135

printf "root\nmsfadmin\nuser\nservice\npostgres\nadmin\nali\nfakeuser123\n" > smtp_users.txt
nmap -p25 --script=smtp-enum-users --script-args smtp-enum-users.methods={VRFY},userdb=smtp_users.txt 192.168.89.135
nmap -p25 --script=smtp-enum-users --script-args smtp-enum-users.methods={RCPT},smtp-enum-users.domain=metasploitable.localdomain,userdb=smtp_users.txt 192.168.89.135
```

![Default and VRFY attempts](challenge29a.png)
![RCPT method](challenge29b.png)

| Attempt | Method | Result |
|---|---|---|
| Default settings | RCPT (no domain) | "Method RCPT returned a unhandled status code" |
| Custom user list | VRFY | "Couldn't find any accounts" |
| Custom user list + domain | RCPT, domain metasploitable.localdomain | **5 users found** |

| Username tested | Found? | Also confirmed in |
|---|---|---|
| root | ✓ | Ch 7 (VRFY), Ch 11, Ch 12 |
| msfadmin | ✓ | Ch 7 (VRFY), Ch 12 |
| user | ✓ | Ch 11, Ch 12 |
| service | ✓ | Ch 11, Ch 12 |
| postgres | ✓ | Ch 11, Ch 12 |
| admin | ✗ | (EXPN admin also failed in Ch 7) |
| ali | ✗ | Only exists in the LDAP lab (Ch 6) |
| fakeuser123 | ✗ | Control (made-up name) |

The test list combined the real users from enum4linux (Challenge 12) with three names that should not exist, so the results could be checked.

### Part 2: Open relay test

**Command:**
```bash
nmap -p25 --script=smtp-open-relay 192.168.89.135
```

![Open relay test](challenge29c.png)

Result: "Server doesn't seem to be an open relay, all tests failed". The test was run twice (18.89 and 18.94 seconds) with the same result:

![Open relay test, repeat](challenge29c-rerun.png)

**Analysis:** The first two attempts failed for technical reasons, not because the server was secure. With default settings, the RCPT method had no valid mail domain, so the server's reply did not match what the script expected. With VRFY, the script only treats code 250 as "user exists", but this Postfix server answers real users with 252 and fake users with 550 (as seen manually in Challenge 7), so the script marked every user as not found. After the server's own domain (metasploitable.localdomain, from the SMTP banner) was given, the RCPT method worked: the server accepted mail for valid users and rejected the others, so Nmap correctly listed all 5 real accounts and none of the 3 fake ones. This shows that automated tools can give false negatives and should be checked against manual testing. The open relay test tried several ways of sending mail through the server to outside addresses, and all were refused, so the server cannot be abused to send spam on behalf of others.

**Security risk:** The server still leaks valid usernames through both VRFY and RCPT TO, which helps attackers build target lists for password guessing. Being a closed relay is good: an open relay would let attackers send spam and phishing that appears to come from the organization.

**Recommendation:** Disable VRFY (`disable_vrfy_command = yes`), configure Postfix to give the same reply for valid and invalid recipients during the SMTP session (or delay rejections), rate-limit and log repeated RCPT attempts, and keep relay restrictions (`smtpd_relay_restrictions`) in place.

---

## Challenge 30 — Final CTF Enumeration

**Objective:** Check the lab's results against the expected findings for a typical vulnerable VM and score how many categories were identified.

**Main target:** Metasploitable 2 (192.168.89.135). Where Metasploitable 2 does not run a service, the finding was tested on another lab host, as noted.

**Commands (new, for SMB guest access):**
```bash
smbclient -L //192.168.89.135 -N
smbclient -L //192.168.89.135 -N --option='client min protocol=NT1'
smbclient //192.168.89.135/tmp -N --option='client min protocol=NT1' -c ls
```

![SMB anonymous access](challenge30a.png)
![SMB2 negotiation failed](challenge30b.png)

The first attempt failed with `NT_STATUS_CONNECTION_DISCONNECTED`, because Kali's smbclient only uses SMB2/SMB3 by default and Samba 3.0.20 only supports the outdated SMB1 (NT1) protocol. After SMB1 was allowed, the server reported "Anonymous login successful", listed its shares (print$, tmp, opt, IPC$, ADMIN$) and allowed the `tmp` share to be read. `tmp` is the server's `/tmp` folder, and it revealed that user msfadmin has an active desktop session (orbit-msfadmin, gconfd-msfadmin), that an X11 server is running (.X11-unix, .X0-lock), and that Tomcat runs through jsvc (5159.jsvc_up).

### Scorecard

| # | Expected finding | Result | Evidence | Challenge |
|---|---|---|---|---|
| 1 | OS: Linux (Ubuntu/Debian) | ✅ Identified | TTL 64; Nmap Linux 2.6.9 – 2.6.33; banners "Postfix (Ubuntu)", "ProFTPD (Debian)", "Samba 3.0.20-Debian"; SYN/ACK window 5792 | 5, 9, 17, 24 |
| 2 | Dozens of open ports | ✅ Identified | 23 open TCP ports (1000 scanned) | 2, 16 |
| 3 | SMB: guest login allowed | ✅ Identified | "Anonymous login successful" with no password; shares listed and `tmp` (/tmp) readable; null session gave 35 users; server only supports outdated SMB1 | 11, 12, 30 |
| 4 | SNMP public string works | ✅ Identified (Windows 10) | `public` returned sysDescr, sysName, interfaces, processes and 5 user accounts. Metasploitable: UDP 161 closed | 4, 14, 22 |
| 5 | DNS zone transfer enabled | ✅ Identified (zonetransfer.me) | AXFR returned 53 records; google.com correctly refused. Metasploitable BIND also an open resolver vulnerable to cache snooping | 15, 23 |
| 6 | LDAP anonymous bind allowed | ✅ Identified (lab OpenLDAP) | Anonymous ldapsearch returned 6 entries incl. Domain Admins member ali. Metasploitable: port 389 closed | 6 |
| 7 | NFS export /home | ✅ Identified (worse) | Export is `/ *`, the entire root filesystem including /home, to any host; mounted read-only | 13, 19 |
| 8 | SMTP VRFY shows valid users | ✅ Identified | VRFY: root and msfadmin 252, fakeuser123 550; Nmap RCPT found root, msfadmin, user, service, postgres | 7, 29 |
| 9 | IKE scan shows PSK support | ⚠️ Partly (lab VPN) | ike-scan identified IKEv2-only, AES-128, SHA1, DH group 2. The VPN uses PSK, but IKEv2 does not reveal the auth method in SA_INIT. Metasploitable: no VPN | 25 |
| 10 | IPv6 address responding | ✅ Identified | fe80::20c:29ff:fe68:1e31 answered multicast ping; 4 services (22, 53, 2121, 5432) open over IPv6; OS Linux 2.6 | 27 |
| 11 | NTP pointing to upstream servers | ✅ Identified (lab ntpsec) | Peers from Debian pool; chain Kali (st 3) → 111.90.158.134 (st 2) → 43.216.110.218 (st 1). Metasploitable: UDP 123 closed | 8, 28 |
| 12 | Service versions and backdoors | ✅ Identified (extra) | vsftpd 2.3.4, Samba 3.0.20, UnrealIRCd, root bindshell on 1524 | 9, 16 |
| 13 | RPC services and anonymous FTP | ✅ Identified (extra) | portmapper, nfs, mountd, nlockmgr, status; anonymous FTP login on port 21 | 10, 19 |

**Score: 12 fully identified + 1 partly identified, out of 13 categories** (requirement: at least 10/13).

**Analysis:** Almost every expected weakness was found. On Metasploitable 2 itself, enumeration confirmed an old Ubuntu/Debian system with 23 open ports, anonymous SMB access, valid users through SMTP, an NFS export of the entire filesystem (worse than the expected `/home` export), IPv6 enabled, outdated services with known backdoors, and an open RPC portmapper. Metasploitable 2 does not run SNMP, LDAP, NTP or an IPsec VPN. For those categories, the same techniques were demonstrated on other lab systems: SNMP on Windows 10, anonymous LDAP and NTP on Kali, a DNS zone transfer on the public training domain zonetransfer.me, and a strongSwan VPN on Kali. The IKE category is only partly met: ike-scan fingerprinted the VPN's version and algorithms, but because the server only supports IKEv2, the authentication method (PSK) is not visible in the first exchange. Several findings would allow immediate compromise without any password: the root shell on port 1524, the NFS export of `/`, and the vsftpd 2.3.4 backdoor.

---

## Conclusion

All 30 challenges were completed, well above the minimum of 10. Enumeration alone, without exploiting anything, was enough to map the whole lab: the operating systems, every service and version, user accounts confirmed across several protocols, privileged groups, file shares, network time sources and IPv6 exposure.

Key lessons from this lab:

1. **One weakness leads to the next.** The NetBIOS <20> entry pointed to SMB, SMB leaked users, and SMTP confirmed them. rpcinfo pointed to mountd, which led to the NFS export of the whole filesystem.
2. **Several sources give confidence.** Accounts such as root and msfadmin were confirmed by up to three unrelated services (Challenge 22).
3. **Tools can be wrong.** Nmap first missed the SMTP users that manual testing had found (Challenge 29), and Nmap's highest OS percentage was not the correct Windows version (Challenge 17). Results should always be checked another way.
4. **Defences work.** The Windows firewall blocked OS detection, Google refused zone transfers, public NTP servers blocked control queries, and Postfix refused to relay mail.

The most important defences are to close unused services, disable anonymous access (SMB, FTP, LDAP, SNMP), keep software updated, and apply the same firewall rules to IPv6 as to IPv4.

---

## Appendix — Lab Notes and Troubleshooting Evidence

These screenshots are kept for completeness. They record problems met during the lab and how they were solved; none of them changes the findings above.

**A1. Terminal output not shown.** In one terminal window, normal output stopped appearing: `nmap --version` and the SMB commands printed nothing, and only error messages (such as a typo in the target address) were visible. The commands were not failing; the terminal itself was faulty.

![Terminal with no output](appendix-terminal-no-output.png)

A new terminal window fixed it, confirmed by `nmap --version` printing normally. Challenge 11 was then run in the new window.

![New terminal working](appendix-new-terminal.png)

**A2. FTP session left open.** After the Challenge 24 Wireshark test, the `nc 192.168.89.135 21` connection was still open, so the next command typed (`sudo ike-scan ...`) was sent to the FTP server instead of the shell, which answered "530 Please login with USER and PASS." The session was closed with `QUIT` before Challenge 25 was run.

![FTP session still open](appendix-ftp-session-open.png)

**A3. Report text pasted into the terminal.** Markdown text from this report was pasted into the terminal by mistake. zsh stopped at the first special character ("event not found") and no command was executed, so the lab was not affected.

![Report text pasted into terminal](appendix-text-pasted.png)

---

All screenshots are stored in the main folder of this repository and named after the challenge they belong to (for example `challenge12d.png`).
