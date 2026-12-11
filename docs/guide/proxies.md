# Proxies (scmproxy)

A **proxy** (`scmproxy`) lets agents in a network zone that cannot reach the OpenSCM
server — a DMZ, an OT or lab network, a branch office — report through one
host at the edge of that zone. Agents connect to the proxy; the proxy makes
the only connection to the server.

```
  zone (no route to the server)           │  firewall: one port, proxy → server
                                          │
  agent ─┐                                │
  agent ─┼── HTTPS :8443 ──▶ scmproxy ────┼────▶ OpenSCM server
  agent ─┘                                │
```

The proxy forwards each agent's request without reading or changing it. The
server still checks every agent's own signature, nonce and send time, so a
proxy cannot forge or alter what an agent reports. A proxy is not a system:
it is not grouped, linked to policies, counted in compliance or toward plan
limits, and it never checks its own host (install the agent beside it for
that).

Proxies are available from 1.2.0 on Linux x86_64 and ARM64, as packages and
as a container image.

!!! info "Not the same as a reverse proxy"
    OpenSCM uses two different kinds of proxy, for different jobs:

    | | **Reverse proxy** (nginx, Caddy) | **scmproxy** (this page) |
    | :--- | :--- | :--- |
    | Where | In front of the server, usually on its host | At the edge of a network zone that cannot reach the server |
    | What for | HTTPS for the server — OpenSCM has no TLS of its own | Relaying the agents of that zone |
    | Certificate | Yours, normally CA-signed (Caddy gets one automatically) | Self-signed, made by scmproxy on first start |
    | Agents need `pin_certificate` | No | Yes, unless you give scmproxy a CA-signed certificate |

    The two work together: an scmproxy connects to the server's normal HTTPS
    URL, through your reverse proxy like any agent.

---

## Setting up a proxy

### 1. Install it

Install the `scmproxy` package on a host at the edge of the zone — one the
agents can reach and that can reach the server. Packages for Debian/Ubuntu,
RedHat/Fedora/openSUSE and Arch are on the
[Downloads](../start/downloads.md#proxy-scmproxy) page.

The package creates a `scmproxy` account (no login shell), installs a
hardened systemd service and an example config, and enables the service
**without starting it**: it has no server to talk to yet.

!!! warning "Not on the server's host"
    Install the proxy in the zone it serves, not on the OpenSCM server. The
    server's package keeps `/var/lib/openscm` to its own account, so the proxy
    could not reach its state folder there, and purging the server would
    delete the proxy's identity.

### 2. Configure it

Edit `/etc/openscm/scmproxy.config`. Only the server URL is required:

```toml
[server]
url          = "https://openscm.example.com"
organization = "default"

[listen]
# The URL agents use to reach this proxy (recommended): the server shows it
# in the install command, so nobody types it by hand.
public_url   = "https://proxy.dmz.example.com:8443"
```

The proxy needs no enrollment token: every proxy waits for an Admin to
approve it. The file holds no secret.

### 3. Start it

```bash
sudo systemctl start scmproxy
```

On first start the proxy makes a key pair and a self-signed certificate in
its state folder, `/var/lib/openscm/scmproxy`, and logs the certificate's
fingerprint:

```bash
grep 'Listening for agents' /var/log/openscm/scmproxy.log
```

```
Listening for agents on 0.0.0.0:8443 (certificate SHA-256 3A:F1:…:9C).
```

You don't need to copy it: the proxy reports it to the server, which puts it
in the [install command](#adding-agents-behind-the-proxy) for you. A
configuration error stops the service instead of restarting it; the reason
is in `/var/log/openscm/scmproxy_error.log`.

### 4. Approve it

In the dashboard open **Systems → Proxies**. The new proxy is listed as
**pending**; an **Admin** approves it (audited as `proxy.approve`). Until
then it checks in but relays nothing.

The **Agents connect to** column shows the URL agents use and the
certificate fingerprint the proxy reported. If the proxy has no
`public_url`, or agents reach it by another name, an Admin sets the URL with
the pencil icon; it then wins over the reported one (audited as
`proxy.agent_url`).

### 5. Open the firewall

- Agents → proxy: TCP 8443 (or your `listen.address`).
- Proxy → server: the server's HTTPS port.

Nothing else is needed.

---

## Adding agents behind the proxy

In **Systems → Proxies**, click **Add agent** on the proxy (or **Systems →
New System** and choose it under **Connect through**). The dialog gives a
ready command with the proxy's URL and certificate fingerprint already in it:

- **Linux, macOS, FreeBSD:**

    ```bash
    curl -fsSL https://repo.openscm.io/install.sh | sh -s -- \
        --server https://proxy.dmz.example.com:8443 \
        --pin 3A:F1:…:9C
    ```

- **Windows** (PowerShell as Administrator): it downloads the installer and
  runs it silently with `/SERVER=`, `/PIN=` and, if you give one, `/TOKEN=`.
- **Existing agent:** see [moving an agent](#moving-an-existing-agent).

Paste an [enrollment token](systems.md#enrollment-tokens-auto-approval) into the dialog to have the agent
approved automatically. It is added to the command in your browser only and
never sent to the server. **Add agent** is greyed out until the proxy is
approved and has reported its certificate (scmproxy 1.2.1 or later) and a
URL.

### Moving an existing agent

On the agent, set the proxy's URL and fingerprint, then restart it. This is
the **Existing agent** tab of the dialog:

```bash
sudo scmclient --url https://proxy.dmz.example.com:8443 --pin 3A:F1:…:9C
sudo systemctl restart scmclient
```

The agent keeps its identity and system ID: the server recognises it through
the proxy. In **Systems**, its row now shows a **via *proxy name*** badge.

From 1.2.2, `--pin` can be left out: `sudo scmclient --url
https://proxy.dmz.example.com:8443` is enough, because the server
[vouches for the proxy's certificate](#vouched-by-the-server). This needs
server and agent 1.2.2, and the agent must have checked in once with the
1.2.2 server (directly or through any proxy) before it moves.

To move it back, point it at the server; changing the URL clears a
fingerprint pin, so no leftover pin gets in the way:

```bash
sudo scmclient --url https://openscm.example.com
sudo systemctl restart scmclient
```

The same settings in the config file, under `[server]`:

```toml
# /etc/openscm/scmclient.config
[server]
url             = "https://proxy.dmz.example.com:8443"
organization    = "default"
pin_certificate = "3A:F1:…:9C"
```

The agent's start banner always shows what it trusts, for example
`Certificate : CA-signed, or pinned for proxy.dmz.example.com:8443: 3A:F1…9C`.
A setting outside `[server]` is ignored with a warning.

### Trusting the proxy's certificate

The proxy's own certificate is self-signed, which agents refuse by default.
There are two ways an agent comes to trust it: the server vouches for it, or
you pin it.

#### Vouched by the server

From 1.2.2, an agent that already knows your server needs no pin. You
approved the proxy on the server, and the agent trusts the server, so the
server can tell the agent which certificate its proxy serves:

1. The agent connects to the proxy, sees a certificate it does not trust,
   and asks the server, through the proxy, which certificate that proxy
   serves. The question carries only the agent's ID, the time and a nonce,
   no system information.
2. The server answers only for an approved proxy that has reported its
   certificate, signed with its own key.
3. The agent pins the certificate only if the answer is signed by the server
   key it already holds, answers this question, and names the certificate it
   actually saw. It logs `The server vouched for the certificate of <host> (proxy
   '<name>'); pinned it.` and checks in. Anything else is refused with a
   security alert.

When the proxy's certificate is renewed, the proxy reports the new one at its
next check-in, and agents ask again and follow it. This works only for
agents without `pin_certificate`: a pin you set is never changed.

A brand-new agent does not hold the server's key yet, so it cannot verify the
answer: it needs a pin, which the install command already includes.

#### Pinning it yourself

`server.pin_certificate` (Windows: registry value `PinCertificate` beside the
agent's other settings) tells the agent what else to accept:

| Value | Accepts |
| :--- | :--- |
| _(unset)_ | Only certificates signed by a public CA — the agent's normal behaviour. |
| A SHA-256 fingerprint | That certificate only. Colons and case do not matter. **Recommended.** |
| `"first-use"` | The certificate the agent sees on its first connection to that host, and only that one after. |

Set it with `scmclient --pin <fingerprint>` (or `first-use`, or `none` to
clear it), `install.sh --pin`, or the Windows installer's `/PIN=`.

A CA-signed certificate is accepted in every case. If the certificate does
not match the pin, the agent refuses to connect and logs a security alert.
If there is no pin and the certificate is refused, the agent logs how to pin
it.

`first-use` is convenient for many agents but trusts whatever answers first;
use it only on a network you trust at that moment. If the proxy's certificate
is replaced, clear a first-use pin with:

```bash
sudo scmclient --reset-proxy-cert
```

### Using your own certificate

To use a certificate from your own CA instead of the self-signed one, give
both files; the `scmproxy` account must be able to read them:

```toml
[listen]
cert_file = "/etc/openscm/scmproxy.crt"
key_file  = "/etc/openscm/scmproxy.key"
```

The agent trusts public CAs only, not the operating system's store, so
agents still need `pin_certificate` for a certificate from a private CA.

---

## Proxy settings

All settings are in `/etc/openscm/scmproxy.config`.

| Parameter | Default | Description |
| :--- | :--- | :--- |
| `server.url` | _(required)_ | The OpenSCM server, `https://` or `http://`. |
| `server.organization` | `default` | The organization the proxy and its agents belong to. A proxy relays agents of its own organization only. |
| `proxy.heartbeat_secs` | `60` | How often the proxy checks in (5 s minimum). |
| `proxy.log_level` | `info` | `error`, `warn`, `info` or `debug`. |
| `proxy.state_dir` | `/var/lib/openscm/scmproxy` | Identity, certificate, pinned server key and upgrade cache. |
| `listen.address` | `0.0.0.0:8443` | Address and port agents connect to. |
| `listen.public_url` | _(none)_ | The URL agents use to reach the proxy, e.g. `https://proxy.dmz.example.com:8443`. Reported to the server for the install command. |
| `listen.cert_file`, `listen.key_file` | _(none)_ | Your own certificate and key, both or neither. |
| `listen.names` | `[]` | Extra DNS names for the self-signed certificate. The host name, `localhost` and the host's addresses are always included. |
| `listen.allowed_agents` | `[]` (any) | Addresses or networks allowed to connect, e.g. `["10.20.0.0/16", "10.30.1.5"]`. |

### Listening on port 443

The service runs without capabilities, so it cannot bind ports below 1024.
To use 443, set `listen.address = "0.0.0.0:443"` and add an override (it
survives upgrades):

```bash
sudo systemctl edit scmproxy
```

```ini
[Service]
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

```bash
sudo systemctl restart scmproxy
```

---

## Upgrading the proxy

A proxy installed from the package (deb, rpm, Arch) upgrades from the
dashboard. When the server carries a newer scmproxy, **Systems → Proxies**
shows **v*X.Y.Z* available**, and an **Admin** clicks **Upgrade** (audited as
`proxy.upgrade`). At its next check-in the proxy:

1. downloads the new version from its own server and checks the SHA-256 the
   server signed;
2. stops, and systemd starts it again;
3. before it starts, a short step of the service running as root checks the
   download again, against its own copy of the server key, and swaps the
   binary only if everything matches: the signed hash, a newer version, a
   Linux binary for this CPU that starts.

Agents behind it reconnect within seconds. A failed attempt is retried
hourly, up to 24 times, and the reason is in `/var/log/openscm/scmproxy.log`.
The proxy's own account can never put another binary in place: that step
trusts only what the server signed.

The package manager still lists the version that was installed. The next
package upgrade brings them back in line.

A proxy in a container shows **update the image to v*X.Y.Z***: pull the new
image and recreate the container. A proxy run some other way (or before
1.2.1) shows **update the package**.

The server's key copy is `/etc/openscm/scmproxy.server-key`. If the server
was reinstalled, remove it along with the proxy's own pin (see
[Troubleshooting](#troubleshooting)).

---

## Agent upgrades through a proxy

When the server tells an agent behind a proxy to upgrade, the agent downloads
the new version from the proxy. The proxy fetches each file from the server
once, checks it against the SHA-256 the server named, and serves it from
`state_dir/cache` to every agent after. A file that does not match is never
served or kept, and the agent checks the hash again before installing.

---

## Running the proxy in a container

The `openscm/scmproxy` image (amd64, arm64) runs as a non-root user and
listens on 8443. Mount the config read-only and keep the state in a volume —
losing it means a new identity and a new certificate:

```yaml
services:
  scmproxy:
    image: openscm/scmproxy:latest
    restart: unless-stopped
    ports:
      - "8443:8443"
    volumes:
      - ./scmproxy.config:/etc/openscm/scmproxy.config:ro
      - scmproxy_state:/var/lib/openscm/scmproxy

volumes:
  scmproxy_state:
```

The fingerprint is in `docker compose logs scmproxy`. The self-signed
certificate names the container, not the Docker host, so have agents pin the
fingerprint, or list the names they use under `listen.names`.

---

## Seeing which systems use a proxy

- **Systems** shows a **via *proxy*** badge on every system that last checked
  in through a proxy. Once any does, a **Connection** filter (Any / Direct /
  Through a proxy) appears; `/systems?via=proxy` opens the list filtered.
- **Systems → Proxies** lists each proxy with its status and last check-in.
- A system that checks in directly again loses the badge.

---

## Troubleshooting

| Symptom | Cause and fix |
| :--- | :--- |
| The service stops right after start | A configuration error, usually no `server.url`. See `/var/log/openscm/scmproxy_error.log`. |
| The proxy logs that it is waiting for approval | Approve it in **Systems → Proxies**. |
| Agents get `503` from the proxy | The proxy has no identity from the server yet: it is still enrolling. |
| Agents get `502` from the proxy | The proxy cannot reach the server. Check the firewall and `server.url`. |
| An agent refuses the proxy's certificate | `pin_certificate` is unset or holds another fingerprint. Run `scmclient --pin <fingerprint>` with the one on **Systems → Proxies**, or `scmclient --reset-proxy-cert` for a first-use pin. |
| An agent without a pin is not vouched for | The server or agent is older than 1.2.2, the agent has not checked in with a 1.2.2 server yet, or the proxy is not approved or has not reported its certificate. Pin it with `scmclient --pin` instead. A security alert about a vouched certificate means the certificate the agent saw is not the one the proxy reported: something else answered at the proxy's address. |
| **Add agent** is greyed out | The proxy is not approved yet, has not reported its certificate (scmproxy before 1.2.1), or has no URL: set `listen.public_url` or the URL on **Systems → Proxies**. |
| A proxy upgrade does not take effect | See `/var/log/openscm/scmproxy.log`: the root step logs why it refused. A proxy not run by the packaged service cannot upgrade itself. |
| The proxy refuses the server's certificate | The proxy trusts public CAs only. Give the server a publicly trusted certificate. |
| The server was reinstalled and the proxy refuses its replies | The proxy pinned the old server key. Run `sudo -u scmproxy scmproxy --reset-server-key` and `sudo rm -f /etc/openscm/scmproxy.server-key`, then restart the proxy. |
| The proxy was deleted in the dashboard | It enrolls again on its next check-in and waits for approval. |

### Removing a proxy

Point the agents back at the server (and clear `pin_certificate`) first. Then
delete the proxy in **Systems → Proxies** and remove the package. A plain
remove keeps `/var/lib/openscm/scmproxy`, so a reinstall is the same proxy
with the same certificate; a Debian `purge` deletes it.
