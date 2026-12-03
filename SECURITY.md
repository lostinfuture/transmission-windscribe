# Security policy

## Deployment posture

`transmission-windscribe` is intended for a trusted local network. The Windscribe control panel on port `9090` has no login password of its own, and Transmission on port `9091` is open on the LAN unless you configure `TRANSMISSION_RPC_USERNAME` and `TRANSMISSION_RPC_PASSWORD`. Do not forward port `9090` or `9091` on your router or expose the container directly to the public internet.

## Secrets and credentials

- Windscribe account passwords are rejected in environment variables and are not written to logs.
- Interactive sign-in stores only the Windscribe session state on the `/windscribe` volume (mode `0700`, owned by `61000:61000`).
- If `TRANSMISSION_RPC_PASSWORD` is configured, supervisor logs redact the value before printing output from lifecycle hooks.

## Container isolation

- The container runs with `no-new-privileges:true`, `cap_add: [NET_ADMIN]`, `/dev/net/tun`, IPv6 disabled by default, and `/run` on tmpfs.
- `transmission-daemon` starts only while the VPN tunnel is active, binds directly to the tunnel IPv4 address, and drops privileges to `PUID:PGID` with its capability bounding set cleared.
- The port `9090` HTTP server rejects non-IP, non-localhost `Host` headers and requires a per-process CSRF token or same-origin `Origin`/`Referer` header on all `POST` requests.

## Reporting a vulnerability

Report suspected security issues privately through GitHub Security Advisories for this repository rather than opening a public issue. Include reproduction steps and the output of `docker run --rm <image> version`.
