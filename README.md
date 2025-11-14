# Security Monitoring Dashboard - Splunk Project

**Author:** Fernand Havugimana  
**Purpose:** Authentication monitoring and threat detection using Splunk SIEM

## Project Overview

This project demonstrates the creation of a comprehensive security monitoring dashboard in Splunk Enterprise for real-time detection of authentication anomalies, failed login attempts, and suspicious access patterns. The dashboard is designed for Security Operations Center (SOC) analysts and identity governance teams.

## Dashboard Components

### 1. **Failed Login Monitoring**
**Purpose:** Detect brute force attacks and credential stuffing attempts

**SPL Query:**
```spl
index=security sourcetype=auth_logs action=failed
| stats count by user, src_ip, dest_host
| where count > 5
| eval severity=case(
    count > 20, "CRITICAL",
    count > 10, "HIGH",
    count > 5, "MEDIUM"
)
| table _time, user, src_ip, dest_host, count, severity
| sort -count
```

**Visualization:** Column chart showing failed login attempts by user over time

**Alert Threshold:** Trigger when count > 10 within 15 minutes

---

### 2. **Successful Login After Multiple Failures**
**Purpose:** Identify potential successful brute force attacks

**SPL Query:**
```spl
index=security sourcetype=auth_logs
| transaction user maxspan=30m
| search action=failed action=success
| eval failed_count=mvcount(mvfilter(match(action, "failed")))
| where failed_count > 5
| table _time, user, src_ip, failed_count, status
| sort -failed_count
```

**Visualization:** Alert table with drill-down capability

**Alert Action:** Email SOC team immediately

---

### 3. **Geographically Impossible Logins**
**Purpose:** Detect account compromise via impossible travel scenarios

**SPL Query:**
```spl
index=security sourcetype=auth_logs action=success
| iplocation src_ip
| sort 0 user _time
| streamstats current=f last(Country) as prev_country, last(_time) as prev_time by user
| eval time_diff=(_time - prev_time)/60
| where Country!=prev_country AND time_diff < 60
| table _time, user, src_ip, Country, prev_country, time_diff
| eval alert="Impossible Travel Detected"
```

**Visualization:** Geolocation map showing source IPs

**Alert Threshold:** Any occurrence triggers HIGH severity alert

---

### 4. **After-Hours Access Monitoring**
**Purpose:** Identify unusual access patterns outside business hours

**SPL Query:**
```spl
index=security sourcetype=auth_logs action=success
| eval hour=strftime(_time, "%H")
| where (hour < 6 OR hour > 20)
| stats count by user, hour, src_ip
| where count > 3
| table _time, user, hour, src_ip, count
| sort -count
```

**Visualization:** Heatmap showing access by hour and user

**Business Rule:** Alert for privileged accounts only

---

### 5. **Privileged Account Activity**
**Purpose:** Monitor all activities by administrators and high-privilege users

**SPL Query:**
```spl
index=security sourcetype=auth_logs
| lookup privileged_users.csv user OUTPUT privilege_level
| where privilege_level >= 4
| stats count, values(action) as actions, dc(src_ip) as unique_ips by user
| table user, count, actions, unique_ips, privilege_level
| sort -count
```

**Visualization:** Timeline with markers for each privileged action

**Compliance Requirement:** All privileged access must be logged per SOX/PCI-DSS

---

### 6. **Dormant Account Activity**
**Purpose:** Detect use of supposedly inactive accounts (potential compromise)

**SPL Query:**
```spl
index=security sourcetype=auth_logs action=success
| lookup dormant_accounts.csv user OUTPUT status, last_login_date
| where status="dormant"
| table _time, user, src_ip, dest_host, last_login_date
| eval days_dormant=round((now() - strptime(last_login_date, "%Y-%m-%d"))/86400, 0)
| sort -days_dormant
```

**Visualization:** Alert list with account details

**Alert Action:** Disable account immediately and notify security team

---

### 7. **Failed MFA Attempts**
**Purpose:** Identify MFA bypass attempts or user training needs

**SPL Query:**
```spl
index=security sourcetype=mfa_logs mfa_status=failed
| stats count by user, mfa_method, src_ip
| where count > 3
| table _time, user, mfa_method, src_ip, count
| sort -count
```

**Visualization:** Pie chart showing MFA failure distribution by method

**Follow-up Action:** User re-training or account investigation

---

### 8. **New User Access Baseline**
**Purpose:** Monitor new user accounts for unusual initial behavior

**SPL Query:**
```spl
index=security sourcetype=auth_logs
| lookup new_users.csv user OUTPUT created_date
| where created_date > relative_time(now(), "-30d@d")
| stats count, dc(dest_host) as unique_systems, values(dest_host) as systems by user
| where unique_systems > 10
| table user, created_date, count, unique_systems, systems
| sort -unique_systems
```

**Visualization:** Bar chart comparing new users' activity levels

**Baseline Period:** 30 days to establish normal behavior

---

### 9. **Access Pattern Anomaly Detection**
**Purpose:** Machine learning-based detection of unusual access behavior

**SPL Query:**
```spl
index=security sourcetype=auth_logs action=success
| timechart span=1h count by user
| anomalydetection count
| where count > 2
| table _time, user, count, anomaly_score
```

**Visualization:** Time series with anomaly markers

**Algorithm:** Splunk ML Toolkit - Density Function

---

### 10. **Compliance Dashboard Summary**
**Purpose:** Executive view of security posture and compliance status

**SPL Query:**
```spl
index=security
| stats 
    count(eval(action="failed")) as failed_logins,
    count(eval(action="success")) as successful_logins,
    dc(user) as unique_users,
    count(eval(mfa_status="failed")) as mfa_failures
| eval 
    success_rate=round((successful_logins / (successful_logins + failed_logins)) * 100, 2),
    mfa_adoption=round((successful_logins - mfa_failures) / successful_logins * 100, 2)
| table failed_logins, successful_logins, unique_users, success_rate, mfa_adoption
```

**Visualization:** Single value panels with trend sparklines

**Audience:** CIO, CISO, Compliance Officer

---

## Alert Configuration

### Critical Alerts (Immediate Response Required)
1. **Impossible Travel** - Real-time email + SMS
2. **Dormant Account Access** - Automated account disable + alert
3. **10+ Failed Logins** - SOC ticket creation

### High Priority Alerts (Response within 1 hour)
1. **Successful Login After Multiple Failures**
2. **Privileged Account After-Hours Access**
3. **MFA Bypass Attempts**

### Medium Priority Alerts (Review daily)
1. **New User Anomalies**
2. **After-Hours Access (standard users)**

## Data Sources Required

1. **Authentication Logs** (`auth_logs`)
   - Windows Event Logs (Event IDs: 4624, 4625, 4634, 4647)
   - Linux `/var/log/auth.log`
   - VPN logs
   - Cloud application logs (O365, Okta, AWS IAM)

2. **MFA Logs** (`mfa_logs`)
   - Duo Security logs
   - Microsoft MFA events
   - Okta MFA logs

3. **Lookup Tables**
   - `privileged_users.csv` - List of admin accounts
   - `dormant_accounts.csv` - Inactive account list
   - `new_users.csv` - Recently provisioned accounts
   - `ip_allowlist.csv` - Trusted IP ranges

## Dashboard Setup Instructions

### 1. Install Splunk Enterprise (Free 60-day trial)
```bash
# Download from splunk.com
wget -O splunk.tgz 'https://download.splunk.com/...'
tar xvzf splunk.tgz -C /opt
/opt/splunk/bin/splunk start --accept-license
```

### 2. Configure Data Inputs
```bash
# Add Windows Event Logs
Settings > Data Inputs > Windows Event Logs > Add New

# Add syslog data
Settings > Data Inputs > UDP > Port 514
```

### 3. Create Lookup Tables
```bash
# Upload CSV files
Settings > Lookups > Lookup table files > Add new
```

### 4. Build Dashboard
```bash
# Create new dashboard
Dashboards > Create New Dashboard > Classic Dashboard
# Add panels using SPL queries above
```

### 5. Set Up Alerts
```bash
# For each critical query
Save As > Alert
Set trigger conditions and actions
```

## Technical Skills Demonstrated

✅ **SIEM Operations** - Splunk query language (SPL)  
✅ **Log Analysis** - Authentication log parsing and correlation  
✅ **Threat Detection** - Brute force, account compromise, insider threats  
✅ **Security Monitoring** - Real-time alerting and dashboarding  
✅ **Compliance Reporting** - Audit-ready documentation  
✅ **Incident Response** - Alert triage and investigation workflows  
✅ **Data Visualization** - Executive dashboards and SOC views  

## Real-World Application

This dashboard simulates enterprise security monitoring used by:
- Security Operations Centers (SOC)
- Identity and Access Management teams
- Compliance and audit teams
- Incident response teams

**Industry Standards:**
- NIST Cybersecurity Framework
- CIS Controls (Access Control Monitoring)
- PCI-DSS Requirement 10 (Logging and Monitoring)
- SOX IT Controls

## Screenshots & Demo

📊 **Dashboard Preview:** `screenshots/splunk_dashboard.png`  
🎥 **Video Walkthrough:** `demo/splunk_demo.mp4`  
📄 **Sample Reports:** `reports/weekly_security_report.pdf`

## Future Enhancements

- [ ] Integration with SOAR platform (Phantom/XSOAR)
- [ ] Machine learning models for behavioral analytics
- [ ] Automated response actions (account disable, IP blocking)
- [ ] Integration with ticketing system (ServiceNow/Jira)
- [ ] Threat intelligence feed correlation
- [ ] Custom App development for IAM-specific monitoring

## Learning Resources Used

- Splunk Fundamentals 1 & 2
- Splunk Security Essentials
- SANS SEC555 (SIEM with Splunk)
- Splunk Boss of the SOC competitions
- Google Cybersecurity Certificate (SIEM module)

## About the Author

**Fernand Havugimana** - Cybersecurity professional specializing in Identity & Access Management and Security Operations. This project demonstrates practical SIEM capabilities and security monitoring expertise developed through 30+ hands-on labs and real-world IT support experience.

**Contact:**
- Email: hkdfernand@gmail.com
- LinkedIn: linkedin.com/in/fernand-havugimana
- Portfolio: fernand-iam.com

---

*Part of cybersecurity portfolio showcasing Security Operations and IAM capabilities.*
