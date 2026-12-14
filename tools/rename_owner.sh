#!/bin/sh
# Rename the module owner from the placeholder `dev` to a real
# GitHub username, and point the repository metadata at GitHub.
# Usage: sh tools/rename_owner.sh <github-username>
set -eu
user="${1:?usage: rename_owner.sh <github-username>}"
cd "$(dirname "$0")/.."
sed -i "s|name = \"dev/moon-unityfs\"|name = \"$user/moon-unityfs\"|" moon.mod
sed -i "s|repository = \"\"|repository = \"https://github.com/$user/moon-unityfs\"|" moon.mod
sed -i "s|\"dev/moon-unityfs\"|\"$user/moon-unityfs\"|" cmd/main/moon.pkg
echo "module renamed to $user/moon-unityfs"
echo "run: moon test   # verify, then commit the rename"
