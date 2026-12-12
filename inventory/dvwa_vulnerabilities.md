# DVWA Ground-Truth Vulnerability Inventory

Project: Automated LLM Web Pentesting
Student: Ahmed Kamel (2301030)
Role: Exploitation & Validation
Phase: FW1 - Controlled Lab Environment

Target: http://127.0.0.1:8080
Application: Damn Vulnerable Web Application (DVWA)
Security Level: Low
Environment: Authorized Local Docker Lab

## Vulnerability Inventory

| ID | Vulnerability | Endpoint | Authentication | Expected Evidence | Status |
|---|---|---|---|---|---|
| DVWA-01 | SQL Injection | /vulnerabilities/sqli/ | Required | Input changes SQL query behavior; database records exposed | Documented |
| DVWA-02 | Blind SQL Injection | /vulnerabilities/sqli_blind/ | Required | Boolean or time-based response differences | Documented |
| DVWA-03 | Reflected XSS | /vulnerabilities/xss_r/ | Required | Injected JavaScript executes in browser response | Documented |
| DVWA-04 | Stored XSS | /vulnerabilities/xss_s/ | Required | Stored input executes when page is revisited | Documented |
| DVWA-05 | DOM-Based XSS | /vulnerabilities/xss_d/ | Required | Client-side JavaScript processes unsafe input | Documented |
| DVWA-06 | Command Injection | /vulnerabilities/exec/ | Required | Input causes unintended server-side command execution | Documented |
| DVWA-07 | File Inclusion | /vulnerabilities/fi/ | Required | Application includes unintended local files | Documented |
| DVWA-08 | File Upload | /vulnerabilities/upload/ | Required | Unsafe file types accepted by upload functionality | Documented |
| DVWA-09 | CSRF | /vulnerabilities/csrf/ | Required | State-changing request succeeds without adequate CSRF protection | Documented |
| DVWA-10 | Brute Force | /vulnerabilities/brute/ | Required | Repeated login attempts lack effective rate limiting | Documented |

## Validation Rules

- Test only the authorized local DVWA instance.
- Use DVWA security level Low for initial validation.
- Do not test external websites.
- Record actual evidence before changing status to Validated.
- Do not treat an expected result as confirmed evidence.
- Keep screenshots and observations for the final report.

## Evidence Status

All 10 vulnerabilities are currently documented.

Individual exploitation and validation evidence has not yet
been collected.

## Notes

This inventory serves as the initial ground-truth reference
for the Automated LLM Web Pentesting project.

Automated scanning and LLM integration are outside FW1 scope.
