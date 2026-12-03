#!/bin/sh
# Unpublished login-page smoke test. No host ports. Does not touch any running container.
set -eu

IMAGE="${TWS_IMAGE:-tws:dev}"

case "${1:-}" in
transmission-windscribe)
	echo "refusing container name $1" >&2
	exit 2
	;;
esac

name="tws-smoke-$(date +%s)-$$"
case "$name" in
transmission-windscribe)
	echo "refusing container name $name" >&2
	exit 2
	;;
esac

cleanup() {
	docker rm -f "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker run -d --name "$name" \
	--cap-add NET_ADMIN \
	--device /dev/net/tun \
	--security-opt no-new-privileges:true \
	--sysctl net.ipv6.conf.all.disable_ipv6=1 \
	--tmpfs /run \
	"$IMAGE" >/dev/null

deadline=$(( $(date +%s) + 120 ))
while :; do
	if docker logs "$name" 2>&1 | grep -q "waiting for login"; then
		break
	fi
	if ! docker inspect -f '{{.State.Running}}' "$name" | grep -qx true; then
		echo "smoke container exited before login wait" >&2
		docker logs "$name" >&2 || true
		exit 1
	fi
	if [ "$(date +%s)" -ge "$deadline" ]; then
		echo "timed out waiting for login" >&2
		docker logs "$name" >&2 || true
		exit 1
	fi
	sleep 2
done

page=$(docker exec "$name" curl -fsS -H 'Host: 127.0.0.1:9090' http://127.0.0.1:9090/)
printf '%s\n' "$page" | grep -q 'action="/login"'
printf '%s\n' "$page" | grep -q 'name="password"'
if printf '%s\n' "$page" | grep -Eq 'https?://'; then
	echo "login page links off the container" >&2
	exit 1
fi

if docker exec "$name" curl -fsS --max-time 3 http://127.0.0.1:9091/transmission/web/ >/dev/null 2>&1; then
	echo "9091 answered before login" >&2
	exit 1
fi

if ! docker inspect -f '{{.State.Running}}' "$name" | grep -qx true; then
	echo "smoke container exited after the login page" >&2
	docker logs "$name" >&2 || true
	exit 1
fi

echo "smoke ok: $name"
