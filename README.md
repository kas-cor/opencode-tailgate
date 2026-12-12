<h1 align="center">OpenCode Tailgate</h1>

<p align="center">Open your private OpenCode server from trusted Tailscale devices without repeated browser pairing.</p>

<p align="center">
  <img alt="Go 1.26" src="https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&amp;logoColor=white">
  <img alt="Docker Compose" src="https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&amp;logoColor=white">
  <img alt="Tailscale WhoIs" src="https://img.shields.io/badge/Tailscale-WhoIs-242424?logo=tailscale&amp;logoColor=white">
</p>

<p align="center">
  <a href="#how-it-works">How it works</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#operations">Operations</a> ·
  <a href="#troubleshooting">Troubleshooting</a>
</p>

Tailgate is an HTTPS reverse proxy for [OpenCode](https://opencode.ai/). It runs alongside OpenCode or on a separate Linux machine in your tailnet. Your browser uses one stable URL. The server password stays on the gateway, outside the image and the browser.

> [!WARNING]
> **You are authorizing a device, not a person.** Anyone who can use an approved device may gain the OpenCode account's permissions, including shell access. Use a low-privilege account, lock your devices and restrict direct access to the backend. Keep OpenCode authentication enabled.

## How it works

```mermaid
flowchart TD
    Browser[Browser] -->|HTTPS over Tailscale| Gate[OpenCode Tailgate]
    Gate -->|TCP peer address| Who[Local tailscaled · WhoIs]
    Who --> Client{Device ID allowed?}
    Client -->|No or unknown| Forbidden[403 Forbidden]
    Client -->|Yes| Route{Backend location?}
    Route -->|Loopback| Auth[Add HTTP Basic credentials]
    Route -->|Tailnet| Backend{Backend ID matches WhoIs?}
    Backend -->|No or unknown| Failed[502 Bad Gateway]
    Backend -->|Yes| Auth
    Auth --> Server[OpenCode server]
```

Tailgate checks the connection's **stable node ID** on each request, not a hostname or a forwarded header. It also checks the browser origin and the requested host. No public listener, Funnel or Tailscale auth key is required.

## Quick start

You need Linux, Docker Engine with Compose v2+, `jq`, an existing OpenCode server accepting Basic authentication, and a host Tailscale daemon in kernel networking mode with MagicDNS and HTTPS certificates enabled. Use one Compose project per backend.

```sh
git clone https://github.com/kas-cor/opencode-tailgate.git
cd opencode-tailgate
```

1. On the **gateway**, inspect your own and peer devices locally. Match the names and IDs to your trusted inventory. Do not post the output publicly.

   ```sh
   tailscale status --json | jq -r '(.Self, .Peer[]) | [.DNSName, .ID, (.TailscaleIPs | join(","))] | @tsv'
   tailscale whois --json CLIENT_TAILSCALE_IP | jq -r '.Node.StableID'
   ```

2. Create the private directory. The example addresses and IDs are placeholders. Edit the copied file, **not** the tracked example.

   ```sh
   umask 077
   mkdir -m 700 private
   cp config.example.json private/config.json
   ```

   See [Configuration](#configuration) for the field reference and loopback example.

3. Use a password manager or secret provisioner to put the **existing server password** alone in `private/password` (not a pairing link or a JSON file). No password goes in Compose, Git, build arguments or shell history. Issue a certificate for the gateway, not the backend. Tailscale HTTPS certificates disclose the hostname in public certificate transparency logs; choose a non-sensitive name. Skip issuance if you already manage a matching certificate.

   ```sh
   name=$(tailscale status --json | jq -r '.Self.DNSName | rtrimstr(".")')
   sudo tailscale cert --cert-file="$PWD/private/tls.crt" --key-file="$PWD/private/tls.key" "$name"
   sudo chown 65532:65532 private/{config.json,password,tls.crt,tls.key}
   sudo chmod 600 private/{config.json,password,tls.crt,tls.key}
   sudo chown 65532:65532 private
   docker compose config --quiet
   docker compose up -d --build
   docker compose ps
   ```

   Commands assume Bash and rootful Docker without UID remapping. Set `GATE_DIR` to a dedicated absolute directory elsewhere if desired. `GATE_UID` and `GATE_GID` default to `65532`; use a dedicated non-root, non-operator UID with read access to these files and permission to query WhoIs. `TS_SOCKET` defaults to `/var/run/tailscale/tailscaled.sock`. A read-only socket mount still allows API calls: never use a privileged daemon identity. The container uses host networking to preserve the TCP peer, a read-only root filesystem, no capabilities and a scratch image. Do not put it behind a CDN, Docker port mapping, SSH forward or another reverse proxy. Keep Tailscale anti-spoofing rules enabled and block non-Tailscale ingress to this port.

4. Open `https://YOUR-GATEWAY-FQDN:8443/`. From an allowed device, check `/api/info` for HTTP 200 and JSON. Repeat from an unlisted device: expect 403 or a tailnet policy block. Do not use `curl -k`. From a machine with direct access, the backend should still reject anonymous API requests.

## Configuration

Start with [config.example.json](config.example.json) for a remote backend. For OpenCode on the **same host**, use loopback and omit `backend_id`:

```json
{
  "host": "gateway.example.ts.net:8443",
  "listen": ["100.64.0.10"],
  "upstream": "http://127.0.0.1:4096",
  "devices": ["replace-with-client-stable-id"]
}
```

| Field | Value |
| --- | --- |
| `host` | Gateway MagicDNS name without a trailing dot, plus a port from 1024 to 65535. Use the same name and port in your browser. |
| `listen` | Gateway Tailscale IP addresses. Include both IPv4 and IPv6 if needed. Wildcards are not accepted. |
| `upstream` | HTTP origin with a literal loopback or Tailscale IP and port. Bracket IPv6 addresses. No credentials or path prefix. |
| `backend_id` | Required for a Tailscale upstream. Use the server's stable node ID, not the gateway's. |
| `devices` | Nonempty list of trusted client stable node IDs. No usernames, IPs or wildcards. |

## Operations

Tailgate prefixes browser and installed app names with the gateway's first DNS label. OpenCode's offline cache expects the original HTML and manifest checksums, so Tailgate serves a network-only service worker instead. Reopen or reload older tabs after the worker updates. Installed shortcuts may retain their old name until the browser updates the app.

- Config, password and TLS files load at startup. After changing them, run `docker compose up -d --force-recreate`. This also closes existing streams. Manage certificate renewal on the host and recreate after renewal; this image **does not renew certificates**. Recreate if `tailscaled` replaces the socket. To stop, use `docker compose down`.
- To revoke access, remove the stable ID and recreate immediately. Also revoke lost devices in Tailscale. Review the ID after re-enrollment. Long-running WebSockets and SSE streams authenticate when opened, not on every frame.

- Only use a direct WireGuard-protected tailnet route or loopback to the trusted backend; HTTP Basic is not encryption. For the strongest isolation run on the backend itself with loopback. No network rule or OpenCode setting is changed by this project.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `401 Unauthorized` | Verify the mounted password belongs to the running OpenCode server. |
| `403 Forbidden` | Check the client ID, socket permissions, MagicDNS name and port. Browser writes and WebSocket upgrades require the exact HTTPS origin. |
| `502 Bad Gateway` | Verify the backend ID, Tailscale routing and OpenCode listener. |
| TLS error | Check the hostname and certificate expiry. Recreate the gateway after renewal. |

The proxy strips cookies and does not follow redirects or log request bodies, URLs or credentials. Keep unrelated applications on separate origins.

## Development

See [AGENTS.md](AGENTS.md) for the project layout, security boundaries and verification checklist.

Go standard library only. `go test -race ./...`, `go vet ./...`, `docker compose build`. The build runs the tests without real credentials. Git and Docker use allowlists; keep deployment data outside the repository where practical. Never force-add private files or paste your real configuration into issues.
