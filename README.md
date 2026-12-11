# Splunk Windows Failed Login Detection Project
## Complete Setup and Progress Reference

**Project:** Splunk Windows Failed Login Detection  
**Purpose:** Build a beginner-level SOC monitoring lab using Splunk Enterprise, Windows Server 2022, and Splunk Universal Forwarder.

---

## 1. Project Objective

The objective is to collect Windows Security logs from a Windows Server machine, forward them to Splunk Enterprise, detect failed login attempts (Windows Event ID 4625), and identify possible brute-force login activity.

This project demonstrates practical skills in:

- SIEM monitoring using Splunk.
- Windows event log collection.
- Splunk Universal Forwarder configuration.
- Windows Security auditing.
- Event ID 4625 analysis.
- SPL (Search Processing Language).
- Failed-login detection.
- Basic SOC alert investigation.

---

## 2. Lab Architecture

The lab uses two Windows environments.

| Component | Installation location |
|---|---|
| Splunk Enterprise | Windows 11 host |
| Splunk Universal Forwarder | Windows Server 2022 VM |
| Virtualization | Oracle VirtualBox |
| Windows domain | deepak.local |
| Forwarding protocol | TCP |
| Forwarding port | 9997 |

### Network configuration

| Component | IP address |
|---|---|
| Windows 11 host-only adapter | 192.168.56.1 |
| Windows Server VM | 10.174.186.168 (observed during setup) |
| Splunk receiving port | 9997 |

**Important:** The VM's IP address was assigned dynamically and may change. The confirmed forwarder destination is `192.168.56.1:9997`.

### Data flow

Windows Server 2022 → Universal Forwarder → Splunk Enterprise → Search & Reporting → Failed Login Detection.

---

## 3. Software Installation

### A. Splunk Enterprise

Installed Splunk Enterprise on the Windows 11 host.

Purpose:
- Receives logs from other machines.
- Indexes and stores events.
- Allows searches using SPL.
- Provides dashboards, reports, and alerts.

### B. Splunk Universal Forwarder

Installed Splunk Universal Forwarder inside the Windows Server 2022 VM.

Installation directory:

`C:\Program Files\SplunkUniversalForwarder`

Purpose:
- Collects Windows event logs.
- Sends collected logs to Splunk Enterprise.
- Runs as a Windows service.

Forwarder version observed:

`10.6.2.5`

### C. Important ports

| Port | Purpose |
|---|---|
| 9997/TCP | Receiving forwarded data |
| 8089/TCP | Splunk management interface |

---

## 4. Configure Splunk Enterprise to Receive Data

On the Windows 11 host:

1. Open Splunk Enterprise.
2. Open Settings.
3. Select Forwarding and receiving.
4. Select Configure receiving.
5. Add a new receiving port.
6. Enter `9997`.
7. Save the configuration.

The receiving port must be enabled before the Universal Forwarder can send data successfully.

### Windows Firewall

An inbound firewall rule was created on the Windows 11 host:

- Display name: `Splunk Forwarder 9997`
- Protocol: TCP
- Local port: 9997
- Profile: Any
- Action: Allow
- Enabled: True

This permits the Windows Server VM to send logs to the host.

---

## 5. Configure Universal Forwarder

Open Command Prompt as Administrator inside the Windows Server VM.

### A. Check the forwarder service

```cmd
sc query SplunkForwarder
```

Purpose: Checks whether the Splunk Universal Forwarder Windows service exists and its current state.

### B. Restart the forwarder

```cmd
"C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" restart
```

Purpose: Restarts the forwarder after configuration changes.

### C. Check the forwarding destination

```cmd
"C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" list forward-server
```

Confirmed output:

```text
Active forwards:
        192.168.56.1:9997

Configured but inactive forwards:
        None
```

Meaning:
- Active forwards: Data forwarding destination is connected.
- Configured but inactive: A destination is configured but not currently connected.

**Result:** The Universal Forwarder successfully connected to Splunk Enterprise.

---

## 6. Configure Windows Event Log Collection

The Universal Forwarder must be configured to collect Windows Security and System logs.

### A. Open the local configuration directory

Run:

```cmd
cd /d "C:\Program Files\SplunkUniversalForwarder\etc\system\local"
```

Purpose: Navigates to the Universal Forwarder's local configuration folder.

### B. Check the configuration file

```cmd
dir inputs.conf*
```

Initially, the file was named:

`inputs.conf.txt`

This was incorrect because Splunk expects the exact filename `inputs.conf`.

### C. Rename the configuration file

```cmd
ren "inputs.conf.txt" "inputs.conf"
```

Verify:

```cmd
dir inputs.conf*
```

Expected filename:

`inputs.conf`

### D. Final inputs.conf configuration

File location:

`C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf`

Configuration:

```ini
[WinEventLog://Security]
disabled = 0
index = main
renderXml = true

[WinEventLog://System]
disabled = 0
index = main
```

Explanation:

- `[WinEventLog://Security]`: Collects Windows Security event logs.
- `disabled = 0`: Enables collection.
- `index = main`: Sends events to the main index.
- `renderXml = true`: Collects events in XML format.
- `[WinEventLog://System]`: Collects Windows System logs.

### E. Restart the forwarder

```cmd
"C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" restart
```

The restart completed successfully.

---

## 7. Verify Windows Logs in Splunk

Open Splunk Enterprise on the Windows 11 host.

Navigate to:

**Apps → Search & Reporting**

Run:

```spl
index=main
| stats count by host, source, sourcetype
```

### Confirmed results

| Host | Source | Sourcetype | Events |
|---|---|---|---:|
| WIN-11S96C53UIV | WinEventLog:Security | XmlWinEventLog:Security | 365 |
| WIN-11S96C53UIV | WinEventLog:System | WinEventLog:System | 144 |

Total observed events: 509.

**Result:** Windows Server Security and System logs successfully reached Splunk Enterprise.

---

## 8. Enable and Verify Windows Failed Login Auditing

The objective is to detect failed login attempts using Windows Event ID 4625.

### A. Check Windows Logon audit policy

Inside the Windows Server VM, open Command Prompt as Administrator.

Run:

```cmd
auditpol /get /subcategory:"Logon"
```

Confirmed output:

```text
System audit policy

Category/Subcategory                      Setting
Logon/Logoff
  Logon                                   Success and Failure
```

Meaning:

- Success: Successful logon events are audited.
- Failure: Failed logon events are audited.

Both were enabled.

### B. Generate test failed-login events

Two incorrect password attempts were generated during testing.

Windows recorded failed login events with Event ID 4625.

### C. Verify Event ID 4625 directly in Windows

Run:

```cmd
wevtutil qe Security /q:"*[System[(EventID=4625)]]" /c:5 /rd:true /f:text
```

Explanation:

- `wevtutil`: Windows Event Log utility.
- `qe Security`: Queries the Security event log.
- `EventID=4625`: Filters failed login events.
- `/c:5`: Displays up to five events.
- `/rd:true`: Displays newest events first.
- `/f:text`: Formats output as readable text.

Confirmed event details included:

| Field | Observed value |
|---|---|
| Event ID | 4625 |
| Account | Administrator |
| Failure reason | Unknown user name or bad password |
| Status | 0xc000006d |
| SubStatus | 0xc000006a |
| Logon Type | 7 |
| Workstation | WIN-11S96C53UIV |
| Source IP | 127.0.0.1 |

Important:
- `0xc000006d` indicates a logon failure.
- `0xc000006a` indicates an incorrect password.
- Logon Type 7 relates to workstation unlock.
- `127.0.0.1` is the local loopback address.

---

## 9. Search for Event ID 4625 in Splunk

On the Windows 11 host, open Splunk Search & Reporting.

Run:

```spl
index=main sourcetype="XmlWinEventLog:Security" "4625"
```

This returned Windows failed-login events.

The event data was available in the raw XML, including:

```xml
<EventID>4625</EventID>
```

However, fields such as `TargetUserName`, `IpAddress`, and `WorkstationName` were not automatically extracted in the expected format.

Therefore, the next step was to extract them using `rex`.

---

## 10. Extract Failed Login Information Using SPL

Run:

```spl
index=main sourcetype="XmlWinEventLog:Security" "4625"
| rex field=_raw "<Data Name='TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name='IpAddress'>(?<IpAddress>[^<]+)"
| rex field=_raw "<Data Name='WorkstationName'>(?<WorkstationName>[^<]+)"
| stats count by TargetUserName, host, WorkstationName, IpAddress
```

### Explanation

- `index=main`: Searches the main index.
- `sourcetype="XmlWinEventLog:Security"`: Searches Windows Security XML events.
- `"4625"`: Filters for failed-login event data.
- `rex`: Extracts information from raw event XML.
- `TargetUserName`: Extracts the attempted account name.
- `IpAddress`: Extracts the source IP.
- `WorkstationName`: Extracts the workstation.
- `stats count`: Counts matching events.

### Confirmed output

| TargetUserName | Host | WorkstationName | IpAddress | Count |
|---|---|---|---|---:|
| Administrator | WIN-11S96C53UIV | WIN-11S96C53UIV | - | 1 |
| Administrator | WIN-11S96C53UIV | WIN-11S96C53UIV | 127.0.0.1 | 14 |

This query demonstrated that failed-login information could be extracted and grouped.

---

## 11. Build Failed Login Threshold Detection

The next objective was to identify repeated failed logins.

Detection condition:

**Three or more failed login attempts within a 5-minute time bucket.**

Run:

```spl
index=main sourcetype="XmlWinEventLog:Security" "4625"
| rex field=_raw "<Data Name='TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name='IpAddress'>(?<IpAddress>[^<]+)"
| bin _time span=5m
| stats count as Failed_Attempts by _time, TargetUserName, IpAddress, host
| where Failed_Attempts >= 3
```

### Explanation

- `bin _time span=5m`: Groups events into fixed five-minute time buckets.
- `stats count`: Counts failed login events per account, IP, host, and time bucket.
- `where Failed_Attempts >= 3`: Displays only groups with three or more failures.

Confirmed result:

| Field | Result |
|---|---|
| Target user | Administrator |
| IP address | 127.0.0.1 |
| Host | WIN-11S96C53UIV |
| Failed attempts | 3 |
| Time bucket | 2026-07-02 06:35 |

Note: This is a fixed five-minute bucket, not a continuously rolling five-minute window. The displayed time is the bucket start time.

---

## 12. Add an Alert Label to the Detection

The final working detection query:

```spl
index=main sourcetype="XmlWinEventLog:Security" "4625"
| rex field=_raw "<Data Name='TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name='IpAddress'>(?<IpAddress>[^<]+)"
| bin _time span=5m
| stats count as Failed_Attempts by _time, TargetUserName, IpAddress, host
| where Failed_Attempts >= 3
| eval Alert="Possible Brute Force Activity"
| table _time, Alert, TargetUserName, IpAddress, host, Failed_Attempts
```

### Confirmed output

| Field | Value |
|---|---|
| Alert | Possible Brute Force Activity |
| TargetUserName | Administrator |
| IpAddress | 127.0.0.1 |
| Host | WIN-11S96C53UIV |
| Failed_Attempts | 3 |

**Result:** The detection query successfully identified repeated failed logins and displayed an alert label.

This is a detection result, not yet an automatically scheduled or notifying Splunk alert.

---

## 13. Important Commands Reference

### Windows Server VM – Command Prompt (Administrator)

| Command | Purpose |
|---|---|
| `sc query SplunkForwarder` | Check forwarder service |
| `"C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" restart` | Restart forwarder |
| `"C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" list forward-server` | Check forwarding destination |
| `cd /d "C:\Program Files\SplunkUniversalForwarder\etc\system\local"` | Open local configuration folder |
| `dir inputs.conf*` | Check inputs.conf filename |
| `ren "inputs.conf.txt" "inputs.conf"` | Rename configuration file |
| `auditpol /get /subcategory:"Logon"` | Check logon auditing policy |
| `wevtutil qe Security /q:"*[System[(EventID=4625)]]" /c:5 /rd:true /f:text` | Find recent failed login events |

### Splunk Search & Reporting – SPL

**1. Check collected logs**

```spl
index=main
| stats count by host, source, sourcetype
```

**2. Search for Event ID 4625**

```spl
index=main sourcetype="XmlWinEventLog:Security" "4625"
```

**3. Extract failed-login details**

```spl
index=main sourcetype="XmlWinEventLog:Security" "4625"
| rex field=_raw "<Data Name='TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name='IpAddress'>(?<IpAddress>[^<]+)"
| rex field=_raw "<Data Name='WorkstationName'>(?<WorkstationName>[^<]+)"
| stats count by TargetUserName, host, WorkstationName, IpAddress
```

**4. Detect repeated failed logins**

```spl
index=main sourcetype="XmlWinEventLog:Security" "4625"
| rex field=_raw "<Data Name='TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name='IpAddress'>(?<IpAddress>[^<]+)"
| bin _time span=5m
| stats count as Failed_Attempts by _time, TargetUserName, IpAddress, host
| where Failed_Attempts >= 3
```

**5. Final alert-style detection**

```spl
index=main sourcetype="XmlWinEventLog:Security" "4625"
| rex field=_raw "<Data Name='TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name='IpAddress'>(?<IpAddress>[^<]+)"
| bin _time span=5m
| stats count as Failed_Attempts by _time, TargetUserName, IpAddress, host
| where Failed_Attempts >= 3
| eval Alert="Possible Brute Force Activity"
| table _time, Alert, TargetUserName, IpAddress, host, Failed_Attempts
```

---

## 14. Current Project Status

| Task | Status |
|---|---|
| Install Splunk Enterprise | Completed |
| Install Universal Forwarder | Completed |
| Configure receiving port 9997 | Completed |
| Configure Windows Firewall | Completed |
| Connect Universal Forwarder to Splunk | Completed |
| Configure Security log collection | Completed |
| Configure System log collection | Completed |
| Verify Windows events in Splunk | Completed |
| Enable/verify failed-login auditing | Completed |
| Generate failed-login events | Completed |
| Detect Event ID 4625 | Completed |
| Extract username and IP address | Completed |
| Build 3+ attempts threshold detection | Completed |
| Add brute-force alert label | Completed |
| Save detection as a reusable report/search | Not yet confirmed |
| Configure scheduled Splunk alert | Pending |
| Configure alert notification | Pending |
| Build SOC dashboard | Pending |
| Test failed login from Windows 11 client | Pending |

---

## 15. Future Work – Next Steps

### Step 1: Save the detection search
Save the final detection query with the name:

`Windows Failed Login Detection`

Description:

`Detects three or more Windows Event ID 4625 failures within a five-minute time bucket.`

### Step 2: Configure a scheduled alert
Configure a Splunk alert that runs the detection query on a schedule and triggers when matching results are found.

### Step 3: Test from another computer
Generate failed logins from the Windows 11 client and check whether the Windows Server/Splunk lab captures the relevant events.

The existing `127.0.0.1` test is a local loopback test, not an external client test.

### Step 4: Create a SOC dashboard
Useful panels:
- Total failed login attempts.
- Failed logins by username.
- Failed logins by source IP.
- Failed logins by host.
- Failed login activity over time.
- Possible brute-force detections.

### Step 5: Learn additional Windows Security events 
After completing Event ID 4625, investigate:
- 4624 – Successful logon.
- 4634 – Account logoff.
- 4648 – Logon using explicit credentials.
- 4672 – Special privileges assigned to a new logon.
- 4720 – User account created.
- 4726 – User account deleted.
- 4740 – User account locked out.
- 4732 – Member added to a security-enabled local group.

---
 
