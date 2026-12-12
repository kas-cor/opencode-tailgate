# OpenCode Tailgate

A small HTTPS reverse proxy for a private OpenCode web server. The browser connects directly over Tailscale. Tailgate asks the local `tailscaled` daemon for the **stable node ID** of the TCP peer on each request and checks an explicit allowlist. Only then does it authenticate to OpenCode with HTTP Basic (`opencode` + a mounted password). No recurring browser pairing, public listener, Funnel, or Tailscale auth key in the image.

```text
Browser on an approved node ── Tailscale + HTTPS ──► Tailgate
                                                     ├─ Unix socket → local WhoIs
                                                     └─ loopback or Tailscale → OpenCode
```

**Trust boundary:** this grants every process/user on an allowed device the permissions of the OpenCode server, potentially including shell access. Use a dedicated low-privilege backend account, trusted devices, device locks and restrictive tailnet grants. This is not per-user authentication or a sandbox. Do not allow shared machines or intermediate proxies. Existing OpenCode ports are not protected by this gateway; keep native authentication on and restrict direct access separately.

## Quick start (Linux)

Requirements: Docker Engine with Compose v2+, a host Tailscale daemon in kernel networking mode, MagicDNS, HTTPS certificates enabled, `jq`, and an existing OpenCode server that accepts Basic authentication. Run the gateway on the OpenCode host or a separate trusted Tailscale node. Use one Compose project per backend.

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

   | Key | Meaning |
   | --- | --- |
   | `host` | Gateway MagicDNS FQDN without trailing dot, followed by `:8443` or another free unprivileged port (1024–65535). Use this exact authority in the browser. |
   | `listen` | Gateway's own Tailscale IP literals. Include both IPv4 and IPv6 if clients use both. No wildcard. |
   | `upstream` | `http://` plus a Tailscale IP and port of the server, or `http://127.0.0.1:4096` on the same machine. IPv6 requires brackets. No hostnames, credentials or path prefixes. |
   | `backend_id` | Stable ID of the upstream node, checked before forwarding to a tailnet IP. Omit for loopback. |
   | `devices` | Nonempty array of allowed client stable IDs, not account names, IPs or node keys. No wildcard. |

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

## Operations

- Config, password and TLS files load at startup. After changing them, run `docker compose up -d --force-recreate`. This also closes existing streams. Manage certificate renewal on the host and recreate after renewal; this image **does not renew certificates**. Recreate if `tailscaled` replaces the socket. To stop, use `docker compose down`.
- To revoke access, remove the stable ID and recreate immediately. Also revoke lost devices in Tailscale. Review the ID after re-enrollment. Long-running WebSockets and SSE streams authenticate when opened, not on every frame.
- 403: check MagicDNS host/port, client ID, browser origin and socket access. 502: verify backend ID, routing, daemon and backend availability. 401: check the backend password. The proxy does not follow redirects or log request bodies, URLs or credentials. Cookies are stripped; keep unrelated applications on separate origins. Browser writes and WebSocket upgrades require the exact HTTPS Origin.
- Only use a direct WireGuard-protected tailnet route or loopback to the trusted backend; HTTP Basic is not encryption. For the strongest isolation run on the backend itself with loopback. No network rule or OpenCode setting is changed by this project.

## Development

Go standard library only. `go test -race ./...`, `go vet ./...`, `docker compose build`. The build runs the tests without real credentials. Git and Docker use allowlists; keep deployment data outside the repository where practical. Never force-add private files or paste your real configuration into issues.
