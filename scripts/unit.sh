#!/bin/sh
# Unit checks inside the Go toolchain container. The workstation has no Go.
set -eu
files=$(gofmt -l .)
if [ -n "$files" ]; then
	printf '%s\n' "$files"
	exit 1
fi
go vet ./...
go test -count=1 ./...
