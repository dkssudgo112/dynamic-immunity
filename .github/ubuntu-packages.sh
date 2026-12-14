#!/usr/bin/env bash
# These test prerequisites come from Ubuntu. An unavailable third-party feed on the
# hosted runner must not break their installation. Keep the runner's signed sources.
set -euo pipefail

options=(-o Acquire::Retries=3)
if [[ -s /etc/apt/sources.list.d/ubuntu.sources ]]; then
  options+=(-o Dir::Etc::sourcelist=/etc/apt/sources.list.d/ubuntu.sources -o Dir::Etc::sourceparts=-)
elif grep -q '^deb .*ubuntu' /etc/apt/sources.list 2>/dev/null; then
  options+=(-o Dir::Etc::sourcelist=/etc/apt/sources.list -o Dir::Etc::sourceparts=-)
fi

sudo apt-get "${options[@]}" update
sudo apt-get "${options[@]}" install -y "$@"
