#!/bin/sh
set -eu
umask 007
config=/var/lib/lab-defense
live=/tmp/lab-policy
spool=/var/lib/lab-ingress
hours="${INGRESS_LOG_HOURS:-24}"
case "$hours" in
  ''|*[!0-9]*|0*|????*) hours=24 ;;
esac

revision() {
  number="$(cat "$config/request" 2>/dev/null || true)"
  case "$number" in
    ''|*[!0-9]*) return 1 ;;
    *) printf '%s' "$number" ;;
  esac
}

install_revision() {
  next="$1"
  cp "$config/revisions/$next.rules" "$live/rules.next" || return 1
  cp "$config/revisions/$next.nginx" "$live/meta.next" || return 1
  mv "$live/rules.next" "$live/rules.conf"
  mv "$live/meta.next" "$live/meta.conf"
}

publish() {
  printf '%s\n' "$2" > "$config/.$1.pending"
  mv "$config/.$1.pending" "$config/$1"
}

# The collector names a size only when it has read that much and no experiment is active.
# The WAF appends to an open file, so the log is emptied in place.
trim_waf() {
  read_size="$(cat "$config/waf-consumed" 2>/dev/null || true)"
  case "$read_size" in
    ''|0|*[!0-9]*) return 0 ;;
  esac
  if [ "$(stat -c %s "$spool/waf.jsonl")" = "$read_size" ]; then
    : > "$spool/waf.jsonl"
    rm -f "$config/waf-consumed"
  fi
}

confirmed() {
  wanted="$1"
  tries=0
  while [ "$tries" -lt 20 ]; do
    got="$(wget -qO- -T 1 http://127.0.0.1:8090/internal/policy || true)"
    [ "$got" = "$wanted" ] && return 0
    sleep .2
    tries=$((tries + 1))
  done
  return 1
}

if [ "${1:-}" = "watch" ]; then
  current="$2"
  confirmed "$current" && publish healthy "$current"
  attempted=""
  ticks=0
  while [ -f /tmp/nginx.pid ] && kill -0 "$(cat /tmp/nginx.pid)" 2>/dev/null; do
    next="$(revision || true)"
    if [ -n "$next" ] && [ "$next" != "$current" ] && [ "$next" != "$attempted" ]; then
      attempted="$next"
      if install_revision "$next" && nginx -t -q && nginx -s reload && confirmed "$next"; then
        current="$next"
        publish healthy "$current"
        publish "ack-$next" ok
      else
        install_revision "$current"
        nginx -s reload
        if confirmed "$current"; then
          publish healthy "$current"
        else
          rm -f "$config/healthy"
        fi
        publish "ack-$next" failed
      fi
    fi
    if [ "$next" = "$current" ]; then
      attempted=""
    fi
    if [ "$ticks" -eq 0 ]; then
      find "$spool" -maxdepth 1 -type f -name 'raw-*.jsonl' -mmin "+$((hours * 60))" -delete || true
      find "$spool" -maxdepth 1 -type f -name 'access*.jsonl' -mmin "+$((hours * 60))" -delete || true
      trim_waf || true
      ticks=400
    fi
    ticks=$((ticks - 1))
    sleep .15
  done
  exit 0
fi

mkdir -p "$live"
initial="$(revision || printf 1)"
if ! install_revision "$initial" || ! nginx -t -q; then
  failed="$initial"
  initial=1
  install_revision "$initial"
  nginx -t -q
  publish "ack-$failed" failed
fi
rm -f "$config/healthy"
# The entrypoint starts the master after this script exits.
"$0" watch "$initial" >/dev/null 2>&1 &
