#!/usr/bin/env bash
# Build the wasm mod and install it into the "Easy Auth Dev" instance of Easy Horizon.
# A wasm mod isn't compiled by the launcher (that's `native-build`, for native mods): the tool
# builds mod.wasm and packs target/horizon-mod/<id>.hmod, which goes into the instance's
# horizon-mods/ and is turned on in its horizon-mods.txt.
set -euo pipefail
cd "$(dirname "$0")"

INSTANCE_ID=easy-auth-dev
INSTANCE_NAME="Easy Auth Dev"
# The Horizon build the SDK in Cargo.toml is pinned to.
HORIZON_VERSION=nightly-2026-12-06-11cd443
MOD_ID=$(sed -n 's/^id = "\(.*\)"$/\1/p' horizon-mod.toml | head -1)

cargo horizon-mod build --wasm "$@"

home=$(easy-horizon instance list --json | python3 -c '
import json, sys
for i in json.load(sys.stdin):
    if i["id"] == sys.argv[1]:
        print(i["home"])' "$INSTANCE_ID")
if [ -z "$home" ]; then
    easy-horizon instance create "$INSTANCE_NAME" >/dev/null
    easy-horizon instance version "$INSTANCE_ID" "$HORIZON_VERSION" >/dev/null
    home=$(easy-horizon instance list --json | python3 -c '
import json, sys
print(next(i["home"] for i in json.load(sys.stdin) if i["id"] == sys.argv[1]))' "$INSTANCE_ID")
fi

mkdir -p "$home/horizon-mods"
cp "target/horizon-mod/$MOD_ID.hmod" "$home/horizon-mods/$MOD_ID.hmod"
list="$home/horizon-mods.txt"
touch "$list"
if grep -q "^mod\.$MOD_ID:" "$list"; then
    sed -i "s/^mod\.$MOD_ID:.*/mod.$MOD_ID:true/" "$list"
else
    echo "mod.$MOD_ID:true" >> "$list"
fi
echo "Installed $MOD_ID into $INSTANCE_NAME ($home)"
