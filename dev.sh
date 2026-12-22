#!/bin/sh
# Trailkeep server for local testing. Stores locations itself, encrypted (no recorder needed).
# First run creates dev.db and dev.key with:
#   admin / admin   management account (admin panel, never on the map)
#   test  / test    a normal person, in the group "family" with the fake people (./dev-seed.sh);
#                   their phone signs in with the app password "test" (real phones get a random one)
# Web sign-in asks for an authenticator code (set up on first sign-in). TK_SKIP_2FA=1 ./dev.sh skips it.
#   ./dev.sh              plain HTTP: phones http://<mac-ip>:8080/pub, web http://localhost:8080
#   ./dev.sh --https      HTTPS with a local mkcert certificate (phones must trust it once)
set -e
cd "$(dirname "$0")"
go build -o trailkeep .
IP=$(ipconfig getifaddr en0 || echo localhost)

if [ -f dev.db ]; then
  echo "Using the existing dev.db: accounts, two-step sign-in and phones carry over."
  echo "(To start over: rm -f dev.db* dev.key. You'll set up two-step sign-in and phones again.)"
fi
if [ ! -f dev.db ]; then
  echo admin | ./trailkeep user add admin -db dev.db -key-file dev.key -name "Admin" -admin -allow-weak
  echo test | ./trailkeep user add test -db dev.db -key-file dev.key -name "Test" -allow-weak
  echo test | ./trailkeep user app-password test -db dev.db -key-file dev.key -label "Dev phone"
  ./trailkeep group add family -db dev.db -key-file dev.key
  ./trailkeep group join family test -db dev.db -key-file dev.key
  # Fake people for ./dev-seed.sh (password "fake-person", so the seed can post as them)
  while read -r u name; do
    openssl rand -hex 12 | ./trailkeep user add "$u" -db dev.db -key-file dev.key -name "$name" >/dev/null # web: nobody signs in as them
    echo fake-person | ./trailkeep user app-password "$u" -db dev.db -key-file dev.key >/dev/null
    ./trailkeep group join family "$u" -db dev.db -key-file dev.key >/dev/null
  done <<'PEOPLE'
mila Mila Petrova
georgi Georgi Ivanov
anna Anna Weber
lucas Lucas Costa
yuki Yuki Tanaka
sam Sam Rivera
priya Priya Shah
PEOPLE
fi

ARGS="-db dev.db -key-file dev.key -listen :8080 -web ../frontend/dist ${TK_SKIP_2FA:+-insecure-skip-2fa}"
if [ "$1" != "--https" ]; then
  echo "Phones: http://$IP:8080/pub   Web: http://localhost:8080 (or npm run dev)"
  echo "Accounts: test / test (person), admin / admin (admin panel). Fake people: ./dev-seed.sh"
  exec ./trailkeep serve $ARGS -public-url "http://$IP:8080"
fi

# Local certificate for this Mac's address. Regenerated when the Wi-Fi address changes.
mkdir -p dev-certs
if [ ! -f dev-certs/cert.pem ] || ! grep -q "$IP" dev-certs/hosts 2>/dev/null; then
  command -v mkcert >/dev/null || { echo "Install mkcert first: brew install mkcert" >&2; exit 1; }
  mkcert -cert-file dev-certs/cert.pem -key-file dev-certs/key.pem localhost 127.0.0.1 "$IP"
  echo "localhost 127.0.0.1 $IP" > dev-certs/hosts
fi
echo "Phones: https://$IP:8080/pub   Web: https://localhost:8080   Accounts: test / test, admin / admin"
echo "Phones must trust this certificate once: $(mkcert -CAROOT)/rootCA.pem"
exec ./trailkeep serve $ARGS -public-url "https://$IP:8080" -tls-cert dev-certs/cert.pem -tls-key dev-certs/key.pem
