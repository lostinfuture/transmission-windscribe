# transmission-windscribe

`transmission-windscribe` runs Transmission behind Windscribe's official Linux CLI (`windscribe-cli`) in one Fedora 45 container, managed by a static Go supervisor (`ws-supervisor`). This is an independent project and is not an official Windscribe image.

Port `9090` serves a small web control panel for Windscribe (sign-in, 2FA, location and protocol selection, connect/disconnect, firewall toggle, IP rotation, and status). Port `9091` serves Transmission once the VPN tunnel is up, with a choice of the stock Transmission UI, Flood, or Transmissionic.

Do not forward port `9090` or `9091` on your router. Port `9090` has no login password of its own, and port `9091` is open on your LAN unless you set Transmission RPC credentials.

## How it works

On startup, `ws-supervisor` installs routes for `LOCAL_NETWORK` through the container's original gateway so LAN clients can reach ports `9090` and `9091`. It then starts Windscribe's helper and engine processes with Windscribe's built-in firewall enabled and brings up the VPN connection.

Transmission starts only after the tunnel is active and binds directly to the VPN interface's IPv4 address (`bind_address_ipv4`). If the tunnel drops unexpectedly, the supervisor stops Transmission, waits up to `WS_CONNECT_TIMEOUT` for Windscribe to reconnect, and restarts the connection if needed. When you select the bundled `transmissionic` UI, the supervisor also writes the active exit IP and geolocation to `/run/ws-supervisor/egress.json` so the interface can show your current exit location.

## Quick start

Create local directories for downloads, Transmission state, and the Windscribe session, then start the container with Docker Compose:

```sh
mkdir -p data config windscribe
docker compose up -d
```

Open `http://<host>:9090/` by IP address (the control panel rejects hostnames other than `localhost` to prevent DNS rebinding) and sign in with your Windscribe account. Once Windscribe connects, open Transmission at `http://<host>:9091/`.

Prebuilt `linux/amd64` and `linux/arm64` images are published to `ghcr.io/lostinfuture/transmission-windscribe` (`latest` and semver tags for releases, `edge` for `main`).

## First-time login, 2FA, and CAPTCHA

On a fresh `/windscribe` volume, the container stays running and logs `waiting for login`. Windscribe passwords are never passed through environment variables or written to logs. After login, Windscribe stores its session on `/windscribe` (mode `0700`, owned by UID/GID `61000`).

If Windscribe prompts for a 2FA code, the control panel on port `9090` asks for the code with a 180-second window. If Windscribe requires a CAPTCHA, the page prints a `docker exec -it -u wsvpn ... windscribe-cli login` command so you can finish authentication in a terminal.

Stopping the container disconnects the VPN without logging out, so the next start reconnects automatically. Use the Logout button on port `9090` to clear the saved session. Location, protocol, and port choices submitted from port `9090` are saved in `/windscribe/wrapper.json` and override `WS_LOCATION`, `WS_PROTOCOL`, and `WS_PORT` on later restarts.

Port forwarding, R.O.B.E.R.T., split tunneling, and `windscribe-cli update` are not exposed on the control page. Static-IP port forwards are managed on the Windscribe website.

## Configuration

| Variable | Default | Notes |
| :--- | :--- | :--- |
| `LOCAL_NETWORK` | empty | Comma-separated LAN CIDRs (for example `192.168.1.0/24`); required for LAN access to ports `9090` and `9091` |
| `WS_LOCATION` | `best` | Windscribe location name or `best` |
| `WS_PROTOCOL` | `wireguard` | One of `wireguard`, `udp`, `tcp`, `stealth`, or `wstunnel` |
| `WS_PORT` | unset | Optional VPN port override (`1` to `65535`); unset uses Windscribe's default (`443`) |
| `WS_FIREWALL` | `true` | Enables Windscribe's built-in kill switch firewall |
| `WS_ALLOW_LAN` | `true` | Allows LAN traffic through Windscribe's firewall |
| `WS_IPV6` | `false` | Enable only if you remove the `net.ipv6.conf.all.disable_ipv6=1` sysctl |
| `WS_CONNECT_TIMEOUT` | `90` | Seconds (`15` to `300`) to wait for a connection; raise the healthcheck `start_period` above `180s` if set above `150` |
| `WS_STATUS_INTERVAL` | `30` | Seconds (`10` to `120`) between tunnel status checks |
| `PUID` / `PGID` | `1000` / `1000` | UID and GID for `transmission-daemon`; `61000` is reserved for `wsvpn` and rejected |
| `TRANSMISSION_WEB_UI` | `stock` | Built-in web UI: `stock`, `flood`, or `transmissionic` (overridden by `TRANSMISSION_WEB_HOME`) |
| `TRANSMISSION_RPC_USERNAME` | empty | RPC/web username; requires `TRANSMISSION_RPC_PASSWORD` |
| `TRANSMISSION_RPC_PASSWORD` | empty | RPC/web password; requires `TRANSMISSION_RPC_USERNAME` |
| `TRANSMISSION_RPC_PORT` | `9091` | Transmission RPC and web UI port |
| `TRANSMISSION_HOME` | `/config/transmission-home` | Directory for Transmission `settings.json`, resume files, and torrents |
| `TRANSMISSION_CACHE_SIZE_MIB` | unset (`4`) | Disk cache in MiB (`0` disables it); `TRANSMISSION_CACHE_SIZE_MB` is accepted as an alias |
| `GLOBAL_APPLY_PERMISSIONS` | `true` | Sets ownership of `/data` and `/config` to `PUID:PGID` on startup |
| `OPEN_FILES_LIMIT` | `8192` | `RLIMIT_NOFILE` limit for `transmission-daemon` |
| `LOG_TO_STDOUT` | `true` | Forwards Transmission logs to container stdout |
| `ALLOW_UPNP` | `false` | Keeps UPnP/NAT-PMP disabled unless set to `true` |
| `ALLOW_TORRENT_SCRIPTS` | `false` | Keeps Transmission torrent-event scripts disabled unless set to `true` |

Any Transmission `settings.json` option can also be passed as an uppercase `TRANSMISSION_*` environment variable (for example `TRANSMISSION_DOWNLOAD_DIR`, `TRANSMISSION_INCOMPLETE_DIR`, `TRANSMISSION_WATCH_DIR`, or `TRANSMISSION_PEER_PORT`) and is merged into `settings.json` before `transmission-daemon` starts. Environment variables containing Windscribe account passwords or options from unrelated OpenVPN/WireGuard images are rejected at startup.

The container does not include an auto-restart watchdog. Docker's `healthcheck` reports tunnel and RPC health, and `restart: unless-stopped` brings the container back after a host reboot or fatal exit.

## Lifecycle hooks

You can mount executable scripts under `/scripts/` to run custom commands around container events:

- `/scripts/windscribe-pre-start.sh` runs before Windscribe starts; a non-zero exit stops the container.
- `/scripts/transmission-pre-start.sh` runs before Transmission starts; a non-zero exit logs the error and skips starting Transmission while keeping the supervisor up.
- `/scripts/transmission-post-start.sh`, `/scripts/transmission-pre-stop.sh`, and `/scripts/transmission-post-stop.sh` run after Transmission starts and around shutdown.

## Network inspection with RustNet

The image installs [RustNet](https://github.com/domcyrus/rustnet) for inspecting active connections inside the container:

```sh
docker exec -it transmission-windscribe rustnet --interface any --no-resolve-dns --no-geoip
```

File capabilities (`cap_net_raw`, `cap_bpf`, `cap_perfmon`) are removed from `/usr/bin/rustnet` during the build so `no-new-privileges:true` works without error. Live packet and eBPF capture requires adding those capabilities to the container and mounting `/sys/kernel/btf` read-only.

## Security model

The control panel on port `9090` rejects non-IP, non-localhost `Host` headers to prevent DNS rebinding, requires a per-process CSRF token or same-origin `Origin`/`Referer` header on every `POST`, and sends `X-Frame-Options: DENY` with `frame-ancestors 'none'`.

The container runs with `no-new-privileges:true` and a tmpfs `/run`. `windscribe-cli` runs under the unprivileged `wsvpn` user (`61000:61000`), and `transmission-daemon` drops privileges to `PUID:PGID` with its capability bounding set cleared via `ws-supervisor drop-exec`. See [SECURITY.md](SECURITY.md) for deployment guidance and reporting instructions.

## Building and testing

Build a local image and check installed component versions:

```sh
docker buildx build --load --build-arg SUPERVISOR_VERSION=dev --build-arg WINDSCRIBE_LICENSE=GPLv2 -t tws:dev .
docker run --rm tws:dev version
```

Run Go unit tests and the unpublished login-page smoke test:

```sh
sh scripts/unit.sh
sh scripts/smoke.sh
```

To build and test on a remote Docker host over SSH, set `TWS_HOST=user@docker-host` (or place it in a gitignored `.env.remote` file) and use `scripts/remote.sh {sync|test|build|version|smoke|clean}`.

## Credits and licenses

The Go supervisor and scripts in this repository are licensed under the [Apache License 2.0](LICENSE).

The container image bundles upstream components under their respective licenses (copies are stored under `/usr/share/licenses/` inside the image):

- [Transmission](https://github.com/transmission/transmission) 4.1.5 (GPL-2.0-only OR GPL-3.0-only, with OpenSSL exception)
- [Windscribe CLI](https://github.com/Windscribe/Desktop-App) 2.26.7 unmodified Fedora RPM binaries (GPL-2.0; includes Qt under LGPLv3 notices)
- [flood-for-transmission](https://github.com/johman10/flood-for-transmission) v1.0.1 (GPL-3.0-only)
- [Transmissionic](https://github.com/lostinfuture/transmissionic) v1.10.37 (MIT)
- [RustNet](https://github.com/domcyrus/rustnet) (Apache-2.0)
