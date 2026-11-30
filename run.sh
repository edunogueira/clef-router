#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
BIN=target/x86_64-unknown-linux-musl/release/clef-router
case "${1:-start}" in
  start)
    if [[ -f router.pid ]] && kill -0 "$(cat router.pid)" 2>/dev/null; then
      echo "ja rodando (pid $(cat router.pid))"; exit 0
    fi
    CROUTER_CONFIG="$PWD/config.json" setsid nohup "$BIN" >> router.log 2>&1 < /dev/null &
    echo $! > router.pid
    for i in 1 2 3 4 5; do
      if curl -sf http://127.0.0.1:8090/health >/dev/null; then echo ok; exit 0; fi
      sleep 1
    done
    echo 'falhou - veja router.log'; tail -5 router.log; exit 1
    ;;
  stop)
    if [[ -f router.pid ]] && kill "$(cat router.pid)" 2>/dev/null; then rm -f router.pid; echo parado; else echo "nao rodando"; rm -f router.pid; fi
    ;;
  status)
    curl -s http://127.0.0.1:8090/health || echo fora
    ;;
esac
