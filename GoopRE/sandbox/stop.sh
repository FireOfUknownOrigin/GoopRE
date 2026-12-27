#!/usr/bin/env bash
docker rm -f goop-vm >/dev/null 2>&1 && echo "goop-vm container removed" || echo "no goop-vm container"
[ "${1:-}" = "--image" ] && docker rmi goopre-sandbox && echo "goopre-sandbox image removed"
