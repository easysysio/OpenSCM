# Architecture & Security

OpenSCM is designed with a "Security-First" philosophy. By leveraging the **Rust** 
programming language and a decentralized identity model, we ensure that the management 
infrastructure is as secure as the systems it monitors.

## The Handshake Protocol

OpenSCM operates on a strict **Server-Agent** model. Trust is established through a 
multi-stage cryptographic handshake using **Ed25519** asymmetric keys.

### 1. Registration (ID 0)
When an agent is first deployed, it generates a unique **Ed25519 keypair** locally. 
It then initiates an **ID 0** request, sending its **Public Key** and initial system 
metadata to the server. At this stage, the agent does not yet trust the server.

### 2. The Waiting Room (Pending)
The server receives the registration and assigns a unique ID to the system, but marks 
it as **Pending**. In this state:

- The server will **not** send security policies or compliance tests to the agent.
- The server will **not** disclose its own Server Public Key.
- The agent remains in a restricted heartbeat mode.

### 3. Administrator Approval
A security administrator must manually review and approve the pending system in the 
OpenSCM Dashboard. This prevents unauthorized agents from joining the network.

### 4. Verified Handshake
On the next heartbeat after approval, the server sends its **Server Public Key** to 
the agent. Both parties now possess each other's public keys. All subsequent communication is:

- **Authenticated** — every payload is signed with the sender's Ed25519 private key
- **Integrity-verified** — the receiver verifies the signature before processing
- **Tamper-proof** — a modified payload produces an invalid signature and is rejected

!!! info "Transport Security"
    Payload signing ensures **authenticity and integrity**. Transport **confidentiality** 
    is provided by TLS via a reverse proxy (Nginx, Caddy). This is the correct 
    separation of concerns — signing and encryption serve different security goals.

---

## Core Security Features

### :material-swap-horizontal: Namespaced Identity
Each agent maintains a separate keypair per server URL, stored as local files named 
with an 8-character hash of the server URL. This means:

- **Multi-server support** — one agent can register with multiple OpenSCM servers 
  simultaneously, each with its own independent identity
- **Isolated trust** — compromising one server's relationship doesn't affect others
- **Self-contained** — the agent's identity is stored locally, not dependent on 
  server-side sessions

### :material-autorenew: Self-Healing Identity
If an agent detects that its identity files (the local keypair) have been deleted or 
corrupted, it will automatically initiate a new **ID 0** registration.

!!! warning "Security Notice"
    The server treats a self-healed agent as a **new** registration. An administrator 
    must re-approve the system to restore its **Active** status. This prevents an 
    attacker from impersonating a lost agent without manual oversight.

### :material-shield-check: Memory Safety
By using **Rust**, OpenSCM avoids entire classes of vulnerabilities — buffer overflows, 
use-after-free, data races — that frequently affect security tools written in C or C++. 
This ensures the handshake and verification logic cannot themselves be used as exploit 
vectors.

---

## Proxies (scmproxy)

Agents in a network zone with no route to the server can report through
**scmproxy**, a relay at the edge of that zone (from 1.2.0). It is not the
reverse proxy above, which gives the server HTTPS; scmproxy connects to the
server through it like any agent. The proxy is built
so that putting it in the path adds no new party the agents or the server must
trust with their data.

```
  zone (no route to the server)           │  firewall: one port, proxy → server
                                          │
  agent ─┐                                │
  agent ─┼── HTTPS :8443 ──▶ scmproxy ────┼────▶ OpenSCM server
  agent ─┘                                │
```

### :material-swap-horizontal-bold: A Transparent Relay
The proxy forwards each agent request to the server, and each reply back,
**without changing it**. Agents keep pinning the **server's** key, never the
proxy's, and the server keeps verifying each agent's own signature, nonce and
send time. A compromised proxy can therefore delay or drop traffic, but it
cannot forge or replay a result, a test, a fix or an upgrade.

### :material-card-account-details: Its Own Identity and Approval
A proxy has its own Ed25519 key pair and enrolls with the server like an agent,
always as **pending**: an enrollment token does not approve it, and only an
**Admin** can (agents need an Editor). It wraps every request it forwards in an
envelope it signs, and the server accepts forwarded traffic only from an
approved proxy in the agent's own organization. Anything else is refused before
the agent's request is looked at.

### :material-arrow-up-bold-circle: One Outbound Connection
The proxy connects **out** to the server's normal HTTPS URL. Nothing connects
into the zone, so the only firewall rule needed is proxy → server.

### :material-certificate: Pinned Proxy Certificate
scmproxy serves agents over TLS with a self-signed certificate. Agents accept
it only when told to with `pin_certificate`: either the fingerprint the proxy
logs at start, or `first-use`, which trusts the first certificate seen and
refuses any other after. A CA-signed certificate works without a pin.

### :material-download-lock: Verified Upgrade Cache
Agents behind a proxy download upgrades from it. The proxy fetches each file
from the server once and checks it against the SHA-256 the server named before
caching it and again before serving it; the agent checks it a third time before
installing.

See the [Proxies guide](../guide/proxies.md) for setup.

---

## Privacy Architecture

OpenSCM follows a strict **Privacy-First** data model. This is a core design principle, 
not an afterthought.
