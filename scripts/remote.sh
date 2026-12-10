#!/bin/sh
# Build and test on a remote Docker host over SSH.
# Set TWS_HOST (for example user@docker-host) in the environment or in a gitignored .env.remote file.
# This script does not stop, remove, or reconfigure any container outside this project.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
if [ -f "$ROOT/.env.remote" ]; then
	# shellcheck source=/dev/null
	. "$ROOT/.env.remote"
fi

HOST="${TWS_HOST:-}"
DEST="${TWS_DEST:-build/transmission-windscribe}"

usage() {
	echo "usage: TWS_HOST=user@host scripts/remote.sh {sync|test|build|version|smoke|clean}" >&2
	exit 2
}

require_host() {
	if [ -z "$HOST" ]; then
		echo "error: set TWS_HOST (e.g. user@docker-host) or put TWS_HOST=... in .env.remote" >&2
		exit 2
	fi
}

sync_tree() {
	require_host
	# shellcheck disable=SC2029
	ssh "$HOST" "mkdir -p ~/$DEST"
	if command -v rsync >/dev/null 2>&1; then
		rsync -az --delete --exclude .git --exclude private --exclude '.env' --exclude '.env.*' "$ROOT"/ "$HOST:~/$DEST/"
	else
		# shellcheck disable=SC2029
		ssh "$HOST" "rm -rf ~/$DEST && mkdir -p ~/$DEST"
		# shellcheck disable=SC2029
		tar -C "$ROOT" --exclude .git --exclude private --exclude '.env' --exclude '.env.*' -czf - . | ssh "$HOST" "tar -C ~/$DEST -xzf -"
	fi
}

remote() {
	require_host
	# shellcheck disable=SC2029
	ssh "$HOST" "cd ~/$DEST && $*"
}

[ $# -eq 1 ] || usage
case "$1" in
sync)
	sync_tree
	;;
test)
	sync_tree
	# shellcheck disable=SC2016
	remote 'docker run --rm -v "$PWD":/src:z -w /src -e GOTOOLCHAIN=local -e CGO_ENABLED=0 golang:1.27.5-trixie sh scripts/unit.sh'
	;;
build)
	sync_tree
	remote 'docker buildx build --load --build-arg SUPERVISOR_VERSION=dev --build-arg WINDSCRIBE_LICENSE=GPLv2 -t tws:dev .'
	;;
version)
	remote 'docker run --rm tws:dev version'
	;;
smoke)
	remote 'sh scripts/smoke.sh'
	;;
clean)
	require_host
	# shellcheck disable=SC2029
	ssh "$HOST" "rm -rf ~/$DEST"
	;;
*)
	usage
	;;
esac
