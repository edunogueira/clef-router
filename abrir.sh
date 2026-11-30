#!/bin/sh
# Abre o Clef-router (sobe se preciso) e mostra o log ao vivo.
# Feche a janela ou Ctrl+C para parar de ver o log (o router continua rodando).
DIR=$(dirname "$0")
"$DIR/run.sh" start
"$DIR/run.sh" status
xdg-open http://127.0.0.1:8090/ >/dev/null 2>&1 || true
tail -n 20 -F "$DIR/router.log"
