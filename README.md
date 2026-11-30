# clef-router

Proxy OpenAI-compatible (`127.0.0.1:8090`) que roteia cada mensagem entre [Clef](https://developers.cloudflare.com/workers-ai/models/clef-flash/) / [Clairic](https://developers.cloudflare.com/workers-ai/models/clairic-flash) (baratos, na Cloudflare) e um upstream OpenAI-compatible (llama.cpp local, OpenAI, OpenRouter, OpenCode Go/Zen...). Feito para o [OpenCode](https://opencode.ai) (provider `local`), em Rust std-only.

## Como decide (por mensagem)

1. **Filtro de tools** (se a request traz `tools >= min_tools`): 1 call no Clef (ou Jev) com o catalogo como `choice`, mantem top-k com prob >= min. Erro/baixa confianca = manda todas.
2. **Classificacao**: Clef responde `needs_agent` + `task` (triage/extraction/agent) + confianca.
   - triage/extraction com confianca >= `confidence` -> responde sintetizado, upstream nem acorda;
   - `agent`, ferramentas no historico, texto > `max_simple_chars`, confianca baixa ou erro no CF -> passthrough pro upstream (com `reasoning_effort` classificado pelo Clef, se o perfil declara `efforts`).
3. Resposta sintetica em JSON ou SSE (`finish_reason: stop` + `[DONE]`).

Tudo observavel em `GET /health` (contadores por rota).

## Painel web (`GET /`)

Edita tudo sem tocar no arquivo: upstream (base/key/model/session), **perfis** de upstream (combobox, ex. `local` <-> Go), Cloudflare (account/token/Clef/Clairic), roteamento (`confidence`, `max_simple_chars`), filtro de tools (motor clef|jev, thresholds), effort. Salvar aplica na hora (hot-reload); so a porta `listen` exige restart.

## Rodar

```sh
cp config.example.json config.json  # preencha account_id + token
./run.sh start    # start | stop | status (sem restart: stop + start)
```

Build (sem toolchain C na maquina, via rust-lld):

```sh
RUSTFLAGS="-Clinker=rust-lld" cargo build --release --target x86_64-unknown-linux-musl
```

No `opencode.json`, aponte o provider para `http://127.0.0.1:8090/v1`.

## Atalhos

- `clef-router start|stop|status` (em `~/.local/bin`, wrapper do `run.sh`)
- App *Clef Router* no menu (abre o painel + tail do log).

## Notas

- `config.json` real nunca vai pro git (tem tokens). So o `config.example.json`.
- Endpoint do CF usado: `/ai/run/...` (o `/ai/models/.../inference` rejeita tokens validos com 10001).
- API nativa da Anthropic nao e OpenAI-compatible (use OpenRouter).
- Go (`zen/go`) exige header `x-opencode-session`; Jev via systemone tambem.
