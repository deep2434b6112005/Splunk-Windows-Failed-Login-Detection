# Splunk Windows Failed Login Detection

## Project Overview

A hands-on Security Information and Event Management (SIEM) project using **Splunk Enterprise** and **Splunk Universal Forwarder** to monitor Windows Security logs, detect failed login attempts (Event ID 4625), and identify possible brute-force activity.

The project demonstrates basic SOC monitoring, Windows event log analysis, and threat detection using Splunk Search Processing Language (SPL).

## Objectives

- Configure Splunk Enterprise and Universal Forwarder.
- Collect Windows Security and System event logs.
- Monitor Windows failed login events (Event ID 4625).
- Extract usernames and IP addresses from raw XML events.
- Detect repeated failed login attempts.
- Identify possible brute-force activity using SPL.

## Lab Architecture

```text
Windows Server 2022 VM
        |
        | Windows Security & System Logs
        v
Splunk Universal Forwarder
        |
        | TCP Port 9997
        v
Splunk Enterprise
(Windows 11 Host)
        |
        v
Search & Reporting
        |
        v
Failed Login Detection
(Event ID 4625)
```

## Tools and Technologies

| Tool | Purpose |
|---|---|
| Splunk Enterprise | SIEM and log analysis |
| Splunk Universal Forwarder | Log collection and forwarding |
| Windows Server 2022 | Log source |
| Windows 11 | Splunk host |
| Oracle VirtualBox | Virtualization |
| SPL | Searching and detection |
| Windows Event Viewer | Event investigation |

## Configuration

### 1. Universal Forwarder Configuration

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

### 2. Restart Universal Forwarder

Run Command Prompt as Administrator:

```cmd
"C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" restart
```

### 3. Verify Forwarding Connection

```cmd
"C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" list forward-server
```

Configured receiving destination:

`192.168.56.1:9997`

## Detection Use Case: Failed Login Monitoring

**Windows Event ID 4625** represents a failed logon attempt.

The project uses this event to identify repeated failed login attempts.

### 1. Search Windows Security Logs

```spl
index=main sourcetype="XmlWinEventLog:Security" "4625"
```

### 2. Extract Username and Source IP

```spl
index=main sourcetype="XmlWinEventLog:Security" "4625"
| rex field=_raw "<Data Name='TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name='IpAddress'>(?<IpAddress>[^<]+)"
| rex field=_raw "<Data Name='WorkstationName'>(?<WorkstationName>[^<]+)"
| stats count by TargetUserName, host, WorkstationName, IpAddress
```

### 3. Detect Repeated Failed Login Attempts

Detection threshold: Three or more failed attempts within a fixed five-minute time bucket.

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

## Detection Result

The detection query successfully identified repeated failed login attempts.

| Field | Observed result |
|---|---|
| Alert | Possible Brute Force Activity |
| Username | Administrator |
| Source IP | 127.0.0.1 |
| Host | WIN-11S96C53UIV |
| Failed attempts | 3 |

**Note:** The test used the local loopback address (127.0.0.1). This confirms local failed-login detection, not an external brute-force attack.

## Project Progress

- [x] Splunk Enterprise installation
- [x] Universal Forwarder installation
- [x] Configure receiving port 9997
- [x] Configure Windows Security and System log collection
- [x] Verify forwarded events in Splunk
- [x] Verify Windows Event ID 4625
- [x] Extract username and IP address using SPL
- [x] Detect repeated failed login attempts
- [ ] Configure scheduled Splunk alert
- [ ] Build SOC monitoring dashboard
- [ ] Test failed logins from another client machine

## Future Enhancements

- Scheduled alerting for repeated failed logins.
- SOC dashboard for Windows Security events.
- Monitoring successful and failed logins.
- Detection of suspicious account activity.
- Investigation of additional Windows Security Event IDs.

## Skills Demonstrated

Splunk Enterprise, Splunk Universal Forwarder, SIEM, Windows Event Log Analysis, Windows Server, Active Directory fundamentals, Networking, SPL, Log Monitoring, Event ID 4625, Basic SOC Detection.

## Disclaimer

This project was developed in a controlled virtual lab environment for educational and cybersecurity learning purposes.
