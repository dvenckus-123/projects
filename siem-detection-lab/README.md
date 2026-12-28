# SIEM Detection Lab
Hello, welcome to my SIEM detection lab. 

## Overview
This project demonstrates configuration, threat simulation and detection of different SOC tools.

## Lab Architecture
- **pfSense**: Perimeter firewall (Layer 3-4).
- **Suricata:** IDS (Layer 3–7).
- **Wazuh Server**: SIEM for log collection, correlation & File Integrity Monitoring (FIM).
- **VirusTotal**: Alert enrichment via API.
- **Windows Server**: Domain Controller for Active Directory, DNS & Group Policy.
- **Windows 11 endpoint**: Domain joined workstation as the victim machine. 
- **Kali Linux**: Attack machine used to simulate threats.
- **VirtualBox**: Virtual infrastructure.


<img width="1110" height="599" alt="Untitled Diagram-Page-2 drawio (2)" src="https://github.com/user-attachments/assets/75ed4741-7741-437c-a6d0-c7aae31d4748" />



## Telemetry Data Flow Matrix
To effectively monitor and analyse security events, the detection lab uses a centralized logging pipeline. The matrix below outlines how telemetry moves from generation to ingestion:



| **Telemetry Type** | **Data Generation (The Sources)** | **Collection & Shipping (The Transport)** | **Ingestion & Analysis (The Destination)** | 
| :--- | :--- | :--- | :--- |
| **Endpoint Activity** | Windows Event Logs & Sysmon | Wazuh Agent (Lightweight agent, port 1514) | Wazuh SIEM (Central location) | 
| **Network Activity** | pfSense Firewall Logs | Remote Logging Protocol (Syslog streaming over the network, port 514) | Wazuh SIEM (Central location) | 
| **Intrusion Detection** | Suricata Logs (Hosted on pfSense) | Remote Logging Protocol (Forwarded alongside pfSense system logs, port 514) | Wazuh SIEM (Central location) | 



| **Telemetry Type** | **Data Generation (The Sources)** | **Collection & Shipping (The Transport)** | **Ingestion & Analysis (The Destination)** |
| :--- | :--- | :--- | :--- |
| **Endpoint Activity** | Windows Event Logs & Sysmon | Wazuh Agent (Lightweight agent, port 1514) | Wazuh SIEM (Central location) |
| **Network Activity** | pfSense Firewall Logs | Remote Logging Protocol (Syslog streaming over the network, port 514) | Wazuh SIEM (Central location) |
| **Intrusion Detection** | Suricata Logs (Hosted on pfSense) | Remote Logging Protocol (Forwarded alongside pfSense system logs, port 514) | Wazuh SIEM (Central location) |
| **Threat Intelligence Enrichment** | File hashes & IOCs from Wazuh alerts (FIM / Sysmon) | Wazuh Integrator Daemon (`wazuh-integratord` via HTTPS REST API) | VirusTotal API (Enriches alerts inside Wazuh SIEM) |




## Build Log
Step-by-step setup for every component, in build order, referencing the official documentation throughout. <br> <br>
See [Build Log](docs/build-log.md) for the full walkthrough.


## Defensive Controls
See [Defensive Controls](docs/defensive-controls.md) for more details.

**Network Controls**

* Network segmentation (External_WAN / Secure_LAN)
* Perimeter firewall (pfSense)
* Intrusion detection (Suricata)

**Endpoint Controls**

* Endpoint visibility (Sysmon)
* File Integrity Monitoring (FIM)
* Account lockout policy (Active Directory)

**Detection & Active Response**

* Wazuh SIEM log collection & correlation.
* Threat intelligence enrichment & active response (VirusTotal)


## Simulation #1: Hydra Brute Force
See [Simulation: Hydra Brute Force](docs/simulation-hydra.md) for more details. 

**Summary**:
- Command & target.
-  Authentication failures, password spraying, and credential stuffing against SSH, RDP, and web portals are the most frequent alerts an L1/L2 analyst investigates.
- Screenshots/investigations.
- include mitre tactic and techniques somewhere here
- alert → pivot → timeline → conclusion (represents the core chronological stages of investigating a potential security threat.)
- attacker-side output (Hydra's log) and the defender-side telemetry (Suricata, Wazuh, AD)


## Simulation #2: Malware Infection
See [Simulation: Malware Infection](docs/simulation-malware.md) for more details. 

**Summary**:
- EICAR file
- testmyids?
- Automated hash lookups and enrichment via threat intelligence feeds are standard SOC analyst workflows for triaging suspicious file drops.
- Wazuh deletes files automatically that are flagged malicious by VirusTotal. Automated defence chain.
- alert, pivot, timeline, and conclusion (include mitre tactic and techniques somewhere here)


<br>

## Lessons Learned
See [Lessons Learned](docs/lessons-learned.md) for more details.

**Summary**:
- What broke, false positives, what I would change.


Suricata logs:

• Suricata wasn't sending logs out: Suricata keeps alerts local on pfSense by default. Fix: We turned on Send Alerts to System Log in pfSense so it forwarded them over UDP 514.
• Wazuh didn't recognize the format: Wazuh expects Suricata logs in JSON format, not plain text. Fix: We wrote a custom decoder and rule in Wazuh to read pfSense's plain-text alerts.
• Wazuh rejected the regex syntax: Wazuh's default regex engine is very basic and threw an error on our pattern. Fix: We added type="pcre2" to enable standard regex support.
• Missing hostname broke the match: pfSense sent the log without a hostname, tricking Wazuh into thinking suricata was the server name instead of the program name. Fix: We updated the decoder to look for suricata[PID]: anywhere in the text instead of relying on the header.


issue with wazuh logs appearing delayed or missing. 


What happened

• Old logs looked new: After pausing your VMs overnight, Wazuh was still showing last night's logs (23:54) because live events hadn't resumed yet.
• Wrong display timezone: Once live events started coming in, your browser was showing them 8 hours behind (US Pacific Time instead of UTC).
• Normal apps get filtered out: Wazuh hides normal Sysmon activity (like opening Notepad) and only alerts on suspicious commands.

How we fixed it

• Restarted the services: Restarted the Wazuh services on your server and Windows 11 PC so live logs started flowing again.
• Set Dashboard time to UTC: Changed the Wazuh Dashboard timezone setting to UTC so the timestamps matched Windows Event Viewer.
• Tested with a suspicious command: Ran an encoded PowerShell command to prove Sysmon alerts were working and showing up on time.




rule 100100 was failing  because <same_srcip /> does not work with Windows Eventchannel logs. While your XML syntax is valid, Windows events decoded via eventchannel do not populate the standard static srcip field. Instead, they store the source IP inside a dynamic JSON field (win.eventdata.ipAddress).




Fix the Source IP Tag:
Replace <same_srcip /> with <same_field>win.eventdata.ipAddress</same_field>

<br>
stopped seeing suricata alerts in wazuh (logall was set to no, also local_rules.xml & local_Decoder.xml blocks were completely gone from the ossec.conf in wazuh manager. )

---
