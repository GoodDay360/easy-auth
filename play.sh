#!/usr/bin/env bash
# Start the "Easy Auth Dev" instance in Easy Horizon. Extra arguments go to `play`, such as
# `--world Test --creative` or `--server 127.0.0.1:25565`.
set -euo pipefail
cd "$(dirname "$0")"
easy-horizon play --instance easy-auth-dev "$@"
