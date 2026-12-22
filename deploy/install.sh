#!/usr/bin/env bash
# Trailkeep: install or update next to whatever already runs on this machine.
#
#   mkdir -p ~/trailkeep && cd ~/trailkeep
#   curl -fsSLO https://raw.githubusercontent.com/StoyanovDenislav/trailkeep-server/main/deploy/install.sh
#   bash install.sh
#
# Only touches the folder it runs in: no web server config, no system files, no other containers.
# Picks free ports (from 8080 up) the first time and keeps them afterwards. Re-run it to update.
set -euo pipefail

RAW=${TRAILKEEP_RAW:-https://raw.githubusercontent.com/StoyanovDenislav/trailkeep-server/main}
say() { printf '\033[1m%s\033[0m\n' "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null || die "Docker isn't installed. On Ubuntu: https://docs.docker.com/engine/install/ubuntu/"
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 isn't available ('docker compose'). Install the docker-compose-plugin package."
docker info >/dev/null 2>&1 || die "Can't talk to Docker. Add yourself to the docker group (sudo usermod -aG docker \$USER, then log in again) or run with sudo."

# Is something listening on this TCP port? (ss on Linux, lsof elsewhere)
in_use() {
  if command -v ss >/dev/null; then ss -Hltn "sport = :$1" | grep -q .
  else lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; fi
}
# First free port from $1 up, skipping any in "$2" (already chosen)
free_port() {
  local p=$1
  while in_use "$p" || [[ " $2 " == *" $p "* ]]; do
    p=$((p + 1)); [ "$p" -le 65000 ] || die "no free port found"
  done
  echo "$p"
}
setting() { { grep -E "^$1=" .env 2>/dev/null || true; } | tail -1 | cut -d= -f2-; }
set_setting() { # replace or append KEY=VALUE in .env
  if grep -qE "^$1=" .env; then sed -i.bak -E "s|^$1=.*|$1=$2|" .env && rm -f .env.bak; else echo "$1=$2" >> .env; fi
}

say "Getting docker-compose.yml"
curl -fsSL "$RAW/docker-compose.yml" -o docker-compose.yml.new && mv docker-compose.yml.new docker-compose.yml
if [ ! -f .env ]; then
  curl -fsSL "$RAW/.env.example" -o .env
  first_run=1
else
  first_run=0
fi

http=$(setting TRAILKEEP_HTTP_PORT); https=$(setting TRAILKEEP_HTTPS_PORT); domain=$(setting TRAILKEEP_DOMAIN)
running=$(docker compose ps -q trailkeep 2>/dev/null || true)
if [ "$first_run" = 1 ] || { [ -z "$running" ] && { in_use "${http:-80}" || in_use "${https:-443}"; }; }; then
  if [ -n "$domain" ] && ! in_use 80 && ! in_use 443; then
    http=80; https=443 # free: built-in Let's Encrypt can work
  else
    http=$(free_port 8080 ""); https=$(free_port $((http + 1)) "$http")
    [ -n "$domain" ] && say "Note: ports 80/443 are taken, so built-in Let's Encrypt can't run. Put Trailkeep behind your existing web server, or free those ports."
  fi
  set_setting TRAILKEEP_HTTP_PORT "$http"
  set_setting TRAILKEEP_HTTPS_PORT "$https"
fi
if [ "$(setting TRAILKEEP_BEHIND_PROXY)" = 1 ] && [ "$(setting TRAILKEEP_BIND)" != 127.0.0.1 ]; then
  set_setting TRAILKEEP_BIND 127.0.0.1 # behind a proxy on this machine: don't expose the port to the network
fi

# Public address for invite links and phone setup: the domain, or this machine's LAN address
if [ -z "$domain" ] && [ -z "$(setting TRAILKEEP_PUBLIC_URL)" ]; then
  ip=$( (hostname -I 2>/dev/null || true) | awk '{print $1}')
  [ -n "$ip" ] || ip=$(ipconfig getifaddr en0 2>/dev/null || echo localhost)
  set_setting TRAILKEEP_PUBLIC_URL "http://$ip:$http"
fi

say "Starting Trailkeep (HTTP on port $http)"
docker compose pull --quiet
docker compose up -d

say "Waiting for it to answer"
for _ in $(seq 1 30); do
  curl -fsS "http://127.0.0.1:$http/healthz" >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS "http://127.0.0.1:$http/healthz" >/dev/null 2>&1 || die "Trailkeep didn't start. See: docker compose logs trailkeep"

url=$(setting TRAILKEEP_PUBLIC_URL); [ -n "$domain" ] && [ "$http" = 80 ] && url="https://$domain"
if [ "$(setting TRAILKEEP_BIND)" = 127.0.0.1 ]; then
  say "Trailkeep is running on 127.0.0.1:$http (only reachable through your web server)"
  case "$url" in https://*) say "Public address: $url" ;;
    *) say "Set TRAILKEEP_PUBLIC_URL in .env to your https:// address, then run this script again." ;; esac
else
  say "Trailkeep is running: $url"
fi
link=$( (docker compose logs trailkeep 2>/dev/null || true) | { grep -oE 'https?://[^ ]+/setup/[0-9a-f]+' || true; } | tail -1)
if [ -n "$link" ]; then
  say "First run: create the admin account here (works once):"
  echo "    $link"
fi
echo
echo "Your settings are in $(pwd)/.env. Back up the 'keys' Docker volume separately from the database."
echo "Update later by running this script again."
