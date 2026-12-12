# OWASP Juice Shop Ground-Truth Vulnerability Inventory

Project: Automated LLM Web Pentesting
Student: Ahmed Kamel (2301030)
Role: Cybersecurity 1 - Exploitation & Validation
Phase: FW1 - Controlled Lab Environment

Application: OWASP Juice Shop
Deployment Owner: Adham Sameh (2301047)
Target URL: Not assigned yet
Source: Official OWASP Juice Shop challenge definitions
Status: Documented, not validated

## Vulnerability Inventory

| ID | Vulnerability / Challenge | Endpoint or Entry Point | Authentication | Expected Evidence | Status |
|---|---|---|---|---|---|
| JS-01 | DOM-Based XSS | Search interface, /#/search | No | Unsafe search input executes JavaScript in the browser | Documented |
| JS-02 | Login Admin (SQL Injection) | /rest/user/login | No | SQL injection bypasses authentication and creates an admin session | Documented |
| JS-03 | Confidential Document Exposure | /ftp/ | No | Confidential document can be retrieved without authentication | Documented |
| JS-04 | Admin Section Access | /#/administration | Admin privileges expected | Unauthorized access to administrative functionality | Documented |
| JS-05 | View Basket (Broken Access Control) | /rest/basket/{id} | User session | Another user's basket information becomes accessible | Documented |
| JS-06 | Password Hash Leak | User information REST API | Yes | API response exposes the current user's password hash | Documented |
| JS-07 | Exposed Metrics | /metrics | No | Application metrics accessible without authentication | Documented |
| JS-08 | Error Handling | Application error responses | Varies | Internal error information is exposed | Documented |
| JS-09 | Forged Feedback | Feedback submission functionality | Varies | Feedback can be submitted under another user's identity | Documented |
| JS-10 | Password Strength | Registration interface | No | Application accepts a weak password | Documented |

## Important Notes

1. All entries are based on known OWASP Juice Shop challenges.
2. Endpoints are candidate locations and may vary by version.
3. Authentication requirements must be verified against Adham's instance.
4. No vulnerabilities have been individually validated.
5. No Juice Shop deployment was performed by Ahmed.
6. Validation must use only the authorized local lab.

## Evidence Collection

For each future validation, record:

- Challenge ID
- Application version
- Endpoint
- Authentication state
- Expected behavior
- Observed behavior
- Screenshot or HTTP evidence
- Validation date
- Final status

## References

Official companion guide:
https://pwning.owasp-juice.shop/

Official challenge definitions:
https://github.com/juice-shop/juice-shop/blob/master/data/static/challenges.yml

## Scope

FW1: Documentation and ground-truth preparation only.

Automated scanning, exploitation wrappers, and LLM integration
are outside the current phase.
