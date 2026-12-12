# Working on OpenCode Tailgate

These instructions apply to the entire repository. Keep changes small, reviewable and independent of any particular tailnet.

## Project map

- `main.go` contains configuration validation, TLS listeners, Tailscale WhoIs, browser checks and the reverse proxy. Start with `gateway` to trace request handling.
- `main_test.go` exercises the HTTP handler with a local test backend and a Unix socket standing in for `tailscaled`. No live tailnet or OpenCode account is required.
- `config.example.json` and `README.md` are the user-facing configuration contract. Update both when adding a setting. Keep the documentation in English.
- `Dockerfile` runs tests and builds a static Go binary for a non-root `scratch` image. `compose.yaml` supplies host networking and read-only mounts.

## Security boundaries

1. Authorize the TCP peer using the local Tailscale daemon and an exact stable node ID. Never trust forwarded headers, a DNS label or a username as proof of device identity. Fail closed if identity lookup fails.
2. Verify a remote backend's identity before forwarding credentials. Keep loopback support. Do not accept arbitrary destinations, follow redirects with credentials or derive the upstream from the request.
3. Keep TLS, Host, Origin and browser request checks in place. New local routes must go through the same access checks. Do not relax CSP to inject scripts.
4. Never print authentication headers, passwords, pairing links, private keys or raw request URLs. Use synthetic fixtures and reserved example domains. Do not read deployment files for unit tests.
5. Keep the container non-root, capability-free and read-only. Do not mount the Docker socket. A read-only Unix socket mount can still issue API calls.

## Making changes

- Check `git status --short --branch` first. Preserve unrelated edits. Prefer the Go standard library; discuss new runtime dependencies before introducing them.
- Add a regression test for behavior changes. For authorization work, cover both allow and deny paths and assert that rejected requests never reach the upstream.
- Keep API payloads, SSE and WebSocket upgrades intact. When changing HTML or PWA handling, test initial and dynamically updated titles, the manifest's `name` and `short_name`, unchanged `id` and `start_url`, and response headers after a body rewrite.
- `.gitignore` and `.dockerignore` are allowlists. Add only the required paths. If a new source file is needed, also update the Dockerfile's explicit `COPY` list. Never force-add deployment data.

## Verification

Run from the repository root on a development machine:

```sh
gofmt -l *.go
go test -race ./...
go vet ./...
docker compose config --quiet
docker compose build
git diff --check
```

`gofmt -l` should print nothing. Use a separate test project or image tag on a shared Docker daemon. Documentation-only changes need Markdown rendering, link checks and `git diff --check`, not a container deployment.

Inspect the final diff and untracked files for sensitive values. Report which checks ran and which were skipped. Do not push, publish images, change tailnet policy or restart live services unless explicitly requested.
