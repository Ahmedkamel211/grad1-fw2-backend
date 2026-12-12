# Automated LLM Web Pentesting

## Graduation Project - FW1

Progress Report No. 1

### Team

Ahmed Kamel (2301030)
- Cybersecurity 1
- Exploitation & Validation

Adham Sameh (2301047)
- Tools / Reconnaissance

## Environment

Operating System: Kali Linux 2026.3
Container Runtime: Docker Engine 28.5.2
Docker Compose: 2.40.3

## FW1 Objective

Establish a controlled local environment for testing
intentionally vulnerable web applications.

Ahmed's responsibilities:

1. Deploy DVWA.
2. Verify localhost connectivity.
3. Test deployment reproducibility.
4. Document known DVWA vulnerabilities.
5. Document known Juice Shop vulnerabilities.
6. Record environment configuration and limitations.

Juice Shop deployment belongs to Adham.

## DVWA Deployment

Application: Damn Vulnerable Web Application

Docker image:
vulnerables/web-dvwa:latest

Local URL:
http://127.0.0.1:8080

### Start DVWA

cd /lab
sudo docker compose up -d

### Check Container Status

sudo docker compose ps

### Verify Connectivity

curl -I http://127.0.0.1:8080

Expected response:
HTTP 302 redirect to login.php

### Stop DVWA

sudo docker compose down

### Reset DVWA

WARNING: Removes containers and associated volumes.

cd /lab
sudo docker compose down -v
sudo docker compose up -d

After restarting, initialize the DVWA database
through the application setup page if required.

## Docker Network

Network name: labnet
Driver: bridge

DVWA published port:
127.0.0.1:8080 -> 80/tcp

The Docker bridge currently uses internal: false
because internal: true prevented successful
localhost port publishing in the tested environment.

## Network Security

A temporary iptables rule was added to block
forwarded traffic from the lab bridge to eth0.

The rule was tested against an external TCP
destination and the connection was blocked.

Limitations:

- This does not establish complete outbound isolation.
- Other network interfaces and IPv6 are not covered.
- The rule may disappear after reboot.
- Recreating the Docker network changes its bridge name.
- The rule must not be assumed effective after recreation.

The firewall configuration requires additional
verification before the lab can be considered
fully network-isolated.

## Vulnerability Inventories

DVWA:
inventory/dvwa_vulnerabilities.md

OWASP Juice Shop:
inventory/juice_shop_vulnerabilities.md

Each inventory contains 10 preliminary entries.

Status: Documented, not individually validated.

## Ethical Scope

- Authorized educational targets only.
- DVWA exposed through localhost only.
- No external website testing.
- No privileged Docker containers.
- No Docker socket mounts.
- No automated exploitation in FW1.

## FW1 Limitations

- Juice Shop deployment is handled by Adham.
- Juice Shop inventory is documentation-based.
- Vulnerability evidence is not yet individually collected.
- Complete network isolation remains unverified.

## Out of Scope

- FastAPI wrappers
- Nmap automation
- ZAP automation
- LLM integration
- FW2 / FW3 implementation
