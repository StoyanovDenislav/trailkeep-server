#!/bin/sh
# Fake people around the world, posted through the running dev server (./dev.sh) as each person.
# Re-run any time: timestamps are "now" (Priya is 2 hours old on purpose). Georgi and Anna get a
# trail for today with a stop, to try the course drawing.
set -e
URL=${URL:-http://localhost:8080}/pub
NOW=$(date +%s)
post() { # user json
  curl -sf -o /dev/null -X POST -u "$1:fake-person" -H 'X-Limit-D: phone' -H 'Content-Type: application/json' "$URL" -d "$2" \
    || { echo "Could not post as $1 to $URL. Is ./dev.sh running?" >&2; exit 1; }
}
loc() { # user tid lat lon act vel batt age_seconds inregions_json
  post "$1" "{\"_type\":\"location\",\"tid\":\"$2\",\"lat\":$3,\"lon\":$4,\"act\":\"$5\",\"vel\":$6,\"batt\":$7,\"tst\":$((NOW - $8)),\"inregions\":$9}"
}
trail() { # user tid act vel minutes_ago_start step_minutes "lat lon" ...
  u=$1 t=$2 act=$3 vel=$4 start=$5 step=$6; shift 6; i=0
  for pt in "$@"; do
    set -- $pt
    post "$u" "{\"_type\":\"location\",\"tid\":\"$t\",\"lat\":$1,\"lon\":$2,\"act\":\"$act\",\"vel\":$vel,\"tst\":$((NOW - start*60 + i*step*60))}"
    i=$((i + 1))
  done
}

trail georgi GI vehicle 80 110 5 "42.6977 23.3219" "42.6700 23.4200" "42.6200 23.5600" "42.5800 23.6900"
trail georgi GI still 0 90 5 "42.5590 23.7050" "42.5591 23.7051" "42.5590 23.7052" "42.5591 23.7050" "42.5590 23.7051"
trail georgi GI vehicle 95 65 5 "42.5000 23.9000" "42.4200 24.1500" "42.3500 24.3800" "42.2600 24.5500" "42.1900 24.6800"
trail anna AW walking 5 95 6 "52.5163 13.3777" "52.5170 13.3888" "52.5186 13.3990"
trail anna AW still 0 77 6 "52.5194 13.4010" "52.5195 13.4011" "52.5194 13.4012" "52.5195 13.4010"
trail anna AW walking 5 53 6 "52.5208 13.4094" "52.5219 13.4132" "52.5200 13.4050"

#   user   tid lat      lon       act     vel batt age  inregions
loc mila   MP  42.6977  23.3219   still   0   12   120  '["Home"]'
loc georgi GI  42.1354  24.7453   vehicle 87  64   30   '[]'
loc anna   AW  52.5200  13.4050   walking 5   81   60   '[]'
loc lucas  LC  38.7223  -9.1393   cycling 18  46   45   '[]'
loc yuki   YT  35.6762  139.6503  still   0   93   600  '[]'
loc sam    SR  40.7128  -74.0060  vehicle 42  58   20   '[]'
loc priya  PS  51.5074  -0.1278   running 11  9    7200 '[]'
echo "Seeded 7 fake people in the family group."
