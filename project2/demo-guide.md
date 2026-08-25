# Project 2 Demo Guide

## Overview

This project demonstrates a **pharming attack** in which a victim's DNS resolution is manipulated so that HTTPS traffic destined for the real NYCU is silently redirected to an attacker-controlled machine running a fake server.

**Demo scope:**

| Task | Demoed by | When |
|------|-----------|------|
| Task I | TA | In-class demo |
| Task II | TA | In-class demo |
| Task III | TA | In-class demo |
| Task IV | Student | Online demo |

> Code for Task IV must still be submitted even though it is not run during the in-class demo.

---

## Prerequisites (Attacker VM)

### 1. Install Python dependencies

```bash
pip install hypercorn h2
```

### 2. Prepare TLS certificates

Students are provided with **`rootCA.crt`** (the root CA certificate) and **`rootCA.key`** (its private key). These are distributed by the TA and must be placed in the `certificates/` directory before proceeding.

> **TA note:** The root CA was generated with:
> ```bash
> openssl genrsa -out certificates/rootCA.key 4096
> openssl req -x509 -new -nodes -key certificates/rootCA.key -sha256 -days 1825 \
>     -subj "/C=TW/ST=Taiwan/L=Hsinchu/O=NYCU-CSC/OU=Network Security/CN=NYCU CSC Root CA" \
>     -out certificates/rootCA.crt
> ```

Two leaf certificates must be signed before the demo:

**a) NYCU portal certificate** (used by `fake_server.py`)

```bash
# Generate private key
openssl genrsa -out certificates/nycu.key 2048

# Generate CSR (CN must match the target domain, e.g. www.nycu.edu.tw)
openssl req -new -key certificates/nycu.key \
    -subj "/C=TW/ST=Taiwan/O=NYCU/CN=www.nycu.edu.tw" \
    -addext "subjectAltName=DNS:www.nycu.edu.tw" \
    -out certificates/nycu.csr

# Sign with the provided root CA
openssl x509 -req -in certificates/nycu.csr \
    -CA certificates/rootCA.crt -CAkey certificates/rootCA.key \
    -CAcreateserial -out certificates/nycu.crt -days 365 \
    -extfile <(printf "subjectAltName=DNS:www.nycu.edu.tw")
```

**b) Cloudflare DoH certificate** (used in Task IV to intercept DNS-over-HTTPS)

```bash
openssl genrsa -out certificates/cloudflare.key 2048

openssl req -new -key certificates/cloudflare.key \
    -subj "/C=US/O=Cloudflare/CN=mozilla.cloudflare-dns.com" \
    -addext "subjectAltName=DNS:mozilla.cloudflare-dns.com" \
    -out certificates/cloudflare.csr

openssl x509 -req -in certificates/cloudflare.csr \
    -CA certificates/rootCA.crt -CAkey certificates/rootCA.key \
    -CAcreateserial -out certificates/cloudflare.crt -days 365 \
    -extfile <(printf "subjectAltName=DNS:mozilla.cloudflare-dns.com")
```

Verify the chain:

```bash
openssl verify -CAfile certificates/rootCA.crt certificates/nycu.crt
openssl verify -CAfile certificates/rootCA.crt certificates/cloudflare.crt
```

### 3. Network architecture inside the Attacker VM

Both the fake DoH server and `fake_server.py` are hosted on the **same attacker VM**. From the victim's perspective, all traffic goes to the attacker IP on port **443**. Inside the VM the two services run on separate high ports, and `iptables` routes each connection to the correct service based on destination IP.

```
Victim
  │
  ├─► mozilla.cloudflare-dns.com → attacker_ip_A:443
  │       iptables (PREROUTING): dst attacker_ip_A:443 → localhost:4443
  │       └─ Fake DoH server  (listens on 4443)
  │
  └─► www.nycu.edu.tw          → attacker_ip_B:443
          iptables (PREROUTING): dst attacker_ip_B:443 → localhost:5443
          └─ fake_server.py    (listens on 5443)
```

> The attacker VM must expose **two IP addresses** (e.g. two virtual interfaces or IP aliases) so that `iptables` can distinguish DoH traffic from web traffic by destination IP. The fake DoH server then resolves `www.nycu.edu.tw` to `attacker_ip_B`.

**Add IP alias (if needed):**

```bash
# Replace eth0 and the addresses with your actual interface / subnet
sudo ip addr add <attacker_ip_A>/24 dev <interface>   # for DoH
sudo ip addr add <attacker_ip_B>/24 dev <interface>   # for fake web server
```

**Add iptables rules:**

```bash
# here is just an example. Update the IPs and ports as needed to match your setup.
# DoH traffic: external :443 on attacker_ip_A → fake DoH server :4443
sudo iptables -t nat -A PREROUTING -p tcp -d <attacker_ip_A> --dport 443 -j REDIRECT --to-port 4443

# Web traffic: external :443 on attacker_ip_B → fake_server.py :5443
sudo iptables -t nat -A PREROUTING -p tcp -d <attacker_ip_B> --dport 443 -j REDIRECT --to-port 5443
```

Update `fake_server.py` to match:

```python
LISTEN_PORT = 5443
```

**Verify rules are active:**

```bash
sudo iptables -t nat -L PREROUTING -n -v
```

**Remove rules after the demo:**

```bash
# Replace the IPs and ports as needed to match your setup.
sudo iptables -t nat -D PREROUTING -p tcp -d <attacker_ip_A> --dport 443 -j REDIRECT --to-port 4443
sudo iptables -t nat -D PREROUTING -p tcp -d <attacker_ip_B> --dport 443 -j REDIRECT --to-port 5443
```

---

## Task I — [ARP Spoofing / DNS Cache Poisoning]

> *(Fill in based on project spec.)*

**TA checks:**
- [ ] Victim's ARP table (or DNS cache) has been poisoned
- [ ] Show the relevant tool output / logs

---

## Task II — Intercept DNS-over-HTTPS (DoH)

The victim's browser is configured to use Cloudflare DoH. The attacker intercepts this HTTPS traffic by:

1. Redirecting the victim's traffic for `mozilla.cloudflare-dns.com` to the attacker VM.
2. Running a fake DoH responder on the attacker VM (using `certificates/cloudflare.crt` + `certificates/cloudflare.key`) that returns a crafted DNS response pointing `www.nycu.edu.tw` at the attacker's IP.

**TA checks:**
- [ ] `cloudflare.crt` is signed by the student root CA
- [ ] Victim browser resolves `www.nycu.edu.tw` to the attacker IP (use browser DevTools → Network or `nslookup` in a non-poisoned terminal for comparison)

---

## Task III — Fake HTTPS Server

### Start the server (Attacker VM)

```bash
cd /path/to/project
python3 fake_server.py
```

Expected output:

```
Fake HTTPS server (HTTP/2) started
Listening: 0.0.0.0:4443
Cert: certificates/nycu.crt
```

### Trigger the attack (Victim VM)

Open the victim's browser and navigate to `https://www.nycu.edu.tw`.

**TA checks:**
- [ ] The browser loads the **fake page** (title: 國立陽明交通大學, body shows "這是攻擊頁面")
- [ ] The attacker terminal prints a `[Web] Request:` line confirming the connection was received
- [ ] The browser address bar still shows `https://www.nycu.edu.tw` (no redirect visible to the user)

---

## Task IV — Certificate Trust (Online Demo Only)

> Students perform this task themselves during the online demo. Code must be submitted but will not be run by TAs during the in-class session.

**Goal:** the victim's browser shows a **valid padlock** with no security warnings when visiting the fake site.

**Setup (Victim machine):**

Install the root CA into the OS trust store so that Chrome/Edge/Safari accept the leaf certificate:

```bash
# Ubuntu/Debian
sudo cp certificates/rootCA.crt /usr/local/share/ca-certificates/student-rootCA.crt
sudo update-ca-certificates
```

after that, you have to let firefox trust the root CA as well, since it uses its own certificate store:
- Settings>Privacy & Security>Certificates>View Certificates>Authorities>Import>select rootCA.crt and check "Trust this CA to identify websites"

**Expected browser behavior:**

| Browser | Expected |
|---------|----------|
| Firefox | May display a warning that the certificate is issued by an authority not directly trusted by Firefox (because Firefox maintains its own root store independent of the OS). This is **acceptable**. |

**TA checks (online demo):**
- [ ] Chrome or Edge shows no certificate warning on the fake site
- [ ] Certificate details show the leaf cert was signed by the student root CA

---

## Quick Reference — Demo Checklist

```
Attacker VM
├── Two IPs configured                           ip addr show
├── iptables: attacker_ip_A:443 → :4443 (DoH)   sudo iptables -t nat -L PREROUTING -n -v
├── iptables: attacker_ip_B:443 → :5443 (web)   sudo iptables -t nat -L PREROUTING -n -v
├── Fake DoH server running on :4443
├── fake_server.py running on :5443              python3 fake_server.py
└── nycu.crt + cloudflare.crt signed by rootCA  openssl verify -CAfile certificates/rootCA.crt certificates/nycu.crt

Victim VM
├── Traffic redirected to attacker IPs           check ARP / routing
└── Browser navigates to https://www.nycu.edu.tw → fake page appears
```
