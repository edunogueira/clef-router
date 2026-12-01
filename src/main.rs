//! clef-router: proxy OpenAI-compatible em 127.0.0.1:8090 para o provedor local.
//!
//! Mensagens simples (sem tools na conversa, curtas) passam pelo cerebro de
//! decisao da Cloudflare: triage -> Clef, extracao -> Clairic. Baixa
//! confianca, erro ou classificacao "agent" -> fallback para o modelo local.
//!
//! std only. HTTPS para a Cloudflare via curl.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
use std::thread;

const CRLF: &[u8; 2] = &[13, 10];
const HDR_END: &[u8; 4] = &[13, 10, 13, 10];

fn c() -> &'static str {
    std::str::from_utf8(CRLF).unwrap()
}

fn nl() -> &'static str {
    std::str::from_utf8(&[10u8]).unwrap()
}

mod j {
    #[derive(Clone, Debug)]
    pub enum V {
        Null,
        Bool(bool),
        Num(f64),
        Str(String),
        Arr(Vec<V>),
        Obj(Vec<(String, V)>),
    }

    impl V {
        pub fn get(&self, k: &str) -> Option<&V> {
            if let V::Obj(p) = self {
                p.iter().find(|(n, _)| n == k).map(|(_, v)| v)
            } else if let V::Arr(a) = self {
                k.parse::<usize>().ok().and_then(|i| a.get(i))
            } else {
                None
            }
        }
        pub fn as_str(&self) -> Option<&str> {
            if let V::Str(s) = self { Some(s) } else { None }
        }
        pub fn as_bool(&self) -> Option<bool> {
            if let V::Bool(b) = self { Some(*b) } else { None }
        }
        pub fn as_f64(&self) -> Option<f64> {
            if let V::Num(n) = self { Some(*n) } else { None }
        }
        pub fn as_arr(&self) -> Option<&[V]> {
            if let V::Arr(a) = self { Some(a) } else { None }
        }
    }

    pub fn parse(s: &str) -> Result<V, String> {
        let mut p = P { s: s.as_bytes(), i: 0 };
        let v = p.value()?;
        Ok(v)
    }

    fn b2(a: u8, b: u8) -> String {
        String::from_utf8(vec![a, b]).unwrap()
    }

    pub fn esc(s: &str) -> String {
        let mut o = String::with_capacity(s.len());
        for ch in s.chars() {
            let u = ch as u32;
            match u {
                34 => o.push_str(&b2(92, 34)),
                92 => o.push_str(&b2(92, 92)),
                8 => o.push_str(&b2(92, 98)),
                9 => o.push_str(&b2(92, 116)),
                10 => o.push_str(&b2(92, 110)),
                12 => o.push_str(&b2(92, 102)),
                13 => o.push_str(&b2(92, 114)),
                u if u < 32 => {
                    o.push(92 as char);
                    o.push_str(&format!("u{:04x}", u));
                }
                _ => o.push(ch),
            }
        }
        o
    }

    pub fn jstr(s: &str) -> String {
        format!("{}{}{}", 34 as char, esc(s), 34 as char)
    }

    // shortcut: serializador minimo p/ reescrever o body (filtro de tools).
    // Numeros vao no formato curto; semanticamente identico ao original.
    pub fn ser(v: &V) -> String {
        match v {
            V::Null => "null".to_string(),
            V::Bool(true) => "true".to_string(),
            V::Bool(false) => "false".to_string(),
            V::Num(n) => {
                if n.fract() == 0.0 && n.abs() < 1e15 {
                    format!("{}", *n as i64)
                } else {
                    format!("{}", n)
                }
            }
            V::Str(s) => jstr(s),
            V::Arr(a) => {
                let mut o = String::from("[");
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        o.push(',');
                    }
                    o.push_str(&ser(x));
                }
                o.push(']');
                o
            }
            V::Obj(p) => {
                let mut o = String::from("{");
                for (i, (k, x)) in p.iter().enumerate() {
                    if i > 0 {
                        o.push(',');
                    }
                    o.push_str(&jstr(k));
                    o.push(':');
                    o.push_str(&ser(x));
                }
                o.push('}');
                o
            }
        }
    }

    struct P<'a> {
        s: &'a [u8],
        i: usize,
    }

    impl<'a> P<'a> {
        fn ws(&mut self) {
            while self.i < self.s.len() && matches!(self.s[self.i], 32u8 | 9u8 | 10u8 | 13u8) {
                self.i += 1;
            }
        }

        fn peek(&self) -> Option<u8> {
            self.s.get(self.i).copied()
        }

        fn value(&mut self) -> Result<V, String> {
            self.ws();
            match self.peek().ok_or_else(|| "fim inesperada".to_string())? {
                123 => self.object(),
                91 => self.array(),
                34 => Ok(V::Str(self.string()?)),
                116 => {
                    self.lit("true")?;
                    Ok(V::Bool(true))
                }
                102 => {
                    self.lit("false")?;
                    Ok(V::Bool(false))
                }
                110 => {
                    self.lit("null")?;
                    Ok(V::Null)
                }
                d if d == 45 || (48..=57).contains(&d) => self.number(),
                o => Err(format!("byte inesperado {}", o)),
            }
        }

        fn lit(&mut self, l: &str) -> Result<(), String> {
            if self.s[self.i..].starts_with(l.as_bytes()) {
                self.i += l.len();
                Ok(())
            } else {
                Err(format!("literal {} esperado", l))
            }
        }

        fn number(&mut self) -> Result<V, String> {
            let start = self.i;
            while self.i < self.s.len()
                && matches!(self.s[self.i], 45u8 | 43u8 | 46u8 | 101u8 | 69u8 | (48..=57))
            {
                self.i += 1;
            }
            let t = std::str::from_utf8(&self.s[start..self.i])
                .map_err(|_| "numero invalido".to_string())?;
            t.parse::<f64>()
                .map(V::Num)
                .map_err(|_| "numero invalido".to_string())
        }

        fn object(&mut self) -> Result<V, String> {
            self.i += 1;
            let mut p: Vec<(String, V)> = Vec::new();
            self.ws();
            if self.peek() == Some(125) {
                self.i += 1;
                return Ok(V::Obj(p));
            }
            loop {
                self.ws();
                if self.peek() != Some(34) {
                    return Err("chave invalida".to_string());
                }
                let k = self.string()?;
                self.ws();
                if self.peek() != Some(58) {
                    return Err("dois pontos esperados".to_string());
                }
                self.i += 1;
                let v = self.value()?;
                p.push((k, v));
                self.ws();
                match self.peek().ok_or_else(|| "fim inesperada".to_string())? {
                    44 => {
                        self.i += 1;
                    }
                    125 => {
                        self.i += 1;
                        return Ok(V::Obj(p));
                    }
                    o => return Err(format!(", ou }} esperado, got {}", o)),
                }
            }
        }

        fn array(&mut self) -> Result<V, String> {
            self.i += 1;
            let mut a: Vec<V> = Vec::new();
            self.ws();
            if self.peek() == Some(93) {
                self.i += 1;
                return Ok(V::Arr(a));
            }
            loop {
                let v = self.value()?;
                a.push(v);
                self.ws();
                match self.peek().ok_or_else(|| "fim inesperada".to_string())? {
                    44 => {
                        self.i += 1;
                    }
                    93 => {
                        self.i += 1;
                        return Ok(V::Arr(a));
                    }
                    o => return Err(format!(", ou ] esperado, got {}", o)),
                }
            }
        }

        fn string(&mut self) -> Result<String, String> {
            self.i += 1;
            let mut raw: Vec<u8> = Vec::new();
            loop {
                let ch = *self.s.get(self.i).ok_or_else(|| "string aberta".to_string())?;
                self.i += 1;
                match ch {
                    34 => return String::from_utf8(raw).map_err(|_| "utf-8 invalido".to_string()),
                    92 => {
                        let e = *self.s.get(self.i).ok_or_else(|| "escape aberto".to_string())?;
                        self.i += 1;
                        match e {
                            34 => raw.push(34),
                            92 => raw.push(92),
                            47 => raw.push(47),
                            98 => raw.push(8),
                            102 => raw.push(12),
                            110 => raw.push(10),
                            114 => raw.push(13),
                            116 => raw.push(9),
                            117 => {
                                let h = self
                                    .s
                                    .get(self.i..self.i + 4)
                                    .and_then(|b| std::str::from_utf8(b).ok())
                                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                                    .ok_or_else(|| "unicode invalido".to_string())?;
                                self.i += 4;
                                let (cp, adv): (u32, usize) = if (0xD800u32..0xDC00u32).contains(&h)
                                    && self.s.get(self.i) == Some(&92)
                                    && self.s.get(self.i + 1) == Some(&117)
                                {
                                    match self
                                        .s
                                        .get(self.i + 2..self.i + 6)
                                        .and_then(|b| std::str::from_utf8(b).ok())
                                        .and_then(|h2| u32::from_str_radix(h2, 16).ok())
                                        .filter(|l| (0xDC00u32..0xE000u32).contains(l))
                                    {
                                        Some(l) => (0x10000 + ((h - 0xD800) << 10) + (l - 0xDC00), 6),
                                        None => (0xFFFD, 0),
                                    }
                                } else {
                                    (h, 0)
                                };
                                self.i += adv;
                                let mut buf = [0u8; 4];
                                let s = match char::from_u32(cp) {
                                    Some(x) => x.encode_utf8(&mut buf),
                                    None => std::str::from_utf8(&[0xEF, 0xBF, 0xBD]).unwrap(),
                                };
                                raw.extend_from_slice(s.as_bytes());
                            }
                            _ => return Err("escape invalido".to_string()),
                        }
                    }
                    _ => {
                        raw.push(ch);
                        if ch >= 192 {
                            let n = if ch >= 240 { 4 } else if ch >= 224 { 3 } else { 2 };
                            for _ in 1..n {
                                if self.s.get(self.i).map(|b| (128u8..192u8).contains(&b)).unwrap_or(false)
                                {
                                    raw.push(self.s[self.i]);
                                    self.i += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

// ------------------------------ config / CF -----------------------------

#[derive(Clone)]
struct UpstreamProfile {
    base: String,
    key: String,
    model: String,
    session: String,
    efforts: String,
}

#[derive(Clone)]
struct Cfg {
    listen: String,
    upstream: String,
    upstream_key: String,
    upstream_model: String,
    upstream_session: String,
    upstream_profile: String,
    upstream_profiles: Vec<(String, UpstreamProfile)>,
    cf_account: String,
    cf_token: String,
    cf_base: String,
    cf_clef: String,
    cf_clairic: String,
    conf: f64,
    max_chars: usize,
    tf_enabled: bool,
    tf_min: usize,
    tf_top: usize,
    tf_prob: f64,
    tf_backend: String,
    tf_jev_key: String,
    tf_jev_model: String,
    tf_session: String,
    ef_enabled: bool,
    ef_prob: f64,
    effort_levels: String,
}

fn cfg_path() -> std::path::PathBuf {
    match std::env::var_os("CROUTER_CONFIG") {
        Some(p) => std::path::PathBuf::from(p),
        None => std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("..").join("config.json")))
            .unwrap_or_else(|| std::path::PathBuf::from("config.json")),
    }
}

fn load_cfg() -> Cfg {
    let p = cfg_path();
    let raw = std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("config.json: {} ({})", e, p.display()));
    let v = j::parse(&raw).unwrap_or_else(|e| panic!("config.json invalido: {}", e));
    let cf = v.get("cloudflare").cloned().unwrap_or(j::V::Null);
    let acc = std::env::var("CROUTER_CF_ACCOUNT")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            cf.get("account_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string()
        });
    Cfg {
        listen: v.get("listen").and_then(|x| x.as_str()).unwrap_or("127.0.0.1:8090").to_string(),
        upstream: v
            .get("upstream")
            .and_then(|x| x.as_str())
            .unwrap_or("http://127.0.0.1:8080/v1")
            .to_string(),
        cf_account: acc,
        cf_token: cf
            .get("token")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        cf_base: cf
            .get("base")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        cf_clef: cf
            .get("clef_model")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("clef")
            .to_string(),
        cf_clairic: cf
            .get("clairic_model")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("clairic")
            .to_string(),
        upstream_key: v
            .get("upstream_key")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        upstream_model: v
            .get("upstream_model")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        upstream_session: v
            .get("upstream_session")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        upstream_profile: v
            .get("upstream_profile")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("local")
            .to_string(),
        upstream_profiles: {
            let mut ps: Vec<(String, UpstreamProfile)> = Vec::new();
            if let Some(j::V::Obj(entries)) = v.get("upstream_profiles") {
                for (n, pr) in entries {
                    let s = |k: &str| {
                        pr.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
                    };
                    ps.push((n.clone(), UpstreamProfile { base: s("base"), key: s("key"), model: s("model"), session: s("session"), efforts: s("efforts") }));
                }
            }
            // shortcut: perfil "local" sempre existe (default); nao sobrescreve o salvo.
            if !ps.iter().any(|(n, _)| n == "local") {
                ps.insert(0, ("local".to_string(), UpstreamProfile { base: "http://127.0.0.1:8080/v1".to_string(), key: String::new(), model: String::new(), session: String::new(), efforts: String::new() }));
            }
            ps
        },
        conf: v.get("confidence").and_then(|x| x.as_f64()).unwrap_or(0.6),
        max_chars: v.get("max_simple_chars").and_then(|x| x.as_f64()).unwrap_or(2000.0) as usize,
        tf_enabled: v.get("tool_filter").and_then(|t| t.get("enabled")).and_then(|x| x.as_bool()).unwrap_or(true),
        tf_min: v.get("tool_filter").and_then(|t| t.get("min_tools")).and_then(|x| x.as_f64()).unwrap_or(10.0) as usize,
        tf_top: v.get("tool_filter").and_then(|t| t.get("top_k")).and_then(|x| x.as_f64()).unwrap_or(8.0) as usize,
        tf_prob: v.get("tool_filter").and_then(|t| t.get("min_prob")).and_then(|x| x.as_f64()).unwrap_or(0.3),
        tf_backend: v.get("tool_filter").and_then(|t| t.get("backend")).and_then(|x| x.as_str()).filter(|s| *s == "jev").unwrap_or("clef").to_string(),
        tf_jev_key: v.get("tool_filter").and_then(|t| t.get("jev_key")).and_then(|x| x.as_str()).unwrap_or("").to_string(),
        tf_jev_model: v.get("tool_filter").and_then(|t| t.get("jev_model")).and_then(|x| x.as_str()).filter(|s| !s.is_empty()).unwrap_or("jev-1.14").to_string(),
        tf_session: v.get("tool_filter").and_then(|t| t.get("session")).and_then(|x| x.as_str()).unwrap_or("").to_string(),
        ef_enabled: v.get("effort").and_then(|t| t.get("enabled")).and_then(|x| x.as_bool()).unwrap_or(false),
        ef_prob: v.get("effort").and_then(|t| t.get("min_prob")).and_then(|x| x.as_f64()).unwrap_or(0.6),
        effort_levels: v.get("effort_levels").and_then(|x| x.as_str()).unwrap_or("").to_string(),
    }
}

static TOOLS_FILT: AtomicU64 = AtomicU64::new(0);
static EFFORT: AtomicU64 = AtomicU64::new(0);
static TRIAGE: AtomicU64 = AtomicU64::new(0);
static EXTRACT: AtomicU64 = AtomicU64::new(0);
static PASS: AtomicU64 = AtomicU64::new(0);
static FALLBACK: AtomicU64 = AtomicU64::new(0);

fn bump(which: &AtomicU64) {
    which.fetch_add(1, Ordering::Relaxed);
}

fn log(m: &str) {
    eprintln!("{}", m);
}

fn cf_base(cfg: &Cfg) -> String {
    if let Ok(e) = std::env::var("CROUTER_CF_BASE") {
        if !e.is_empty() {
            return e;
        }
    }
    if !cfg.cf_base.is_empty() {
        return cfg.cf_base.clone();
    }
    "https://api.cloudflare.com/client/v4".to_string()
}

fn cf_call(cfg: &Cfg, path: &str, payload: &str) -> Result<j::V, String> {
    let url = format!("{}/{}", cf_base(cfg), path);
    let out = Command::new("curl")
        .arg("--silent")
        .arg("--show-error")
        .arg("--max-time")
        .arg("45")
        .arg("-X")
        .arg("POST")
        .arg("-H")
        .arg(format!("Authorization: Bearer {}", cfg.cf_token))
        .arg("-H")
        .arg("Content-Type: application/json")
        .arg("--data-binary")
        .arg(payload)
        .arg(url)
        .output()
        .map_err(|e| format!("curl: {}", e))?;
    if !out.status.success() {
        return Err(format!("curl({}): {}", out.status, String::from_utf8_lossy(&out.stderr)));
    }
    let v =
        j::parse(&String::from_utf8_lossy(&out.stdout)).map_err(|e| format!("json CF: {}", e))?;
    let ok = v.get("success").and_then(|x| x.as_bool()).unwrap_or(true);
    if !ok {
        return Err(format!(
            "CF: {}",
            v.get("errors").map(|e| format!("{:?}", e)).unwrap_or_default()
        ));
    }
    match v.get("result") {
        Some(r) => Ok(r.clone()),
        None => Err("CF: sem result".to_string()),
    }
}

// shortcut: aceita nome curto ("clef", "clef-flash") ou id completo ("@cf/...").
// Retorna o id sem o prefixo "@cf/".
fn cf_id(short_or_full: &str) -> String {
    let s = short_or_full.trim();
    if s.is_empty() {
        return "cloudflare/clef".to_string();
    }
    if let Some(rest) = s.strip_prefix("@cf/") {
        return rest.to_string();
    }
    if s.contains('/') {
        return s.trim_start_matches('@').to_string();
    }
    format!("cloudflare/{}", s)
}

fn cf_short(id: &str) -> &str {
    match id.rsplit('/').next() {
        Some(s) if !s.is_empty() => s,
        _ => id,
    }
}

const QUESTIONS_JSON: &str = r#"{
  "needs_agent": {
    "type": "noul",
    "instructions": "Does this message require tools, code, file operations, multi-step reasoning, or general-knowledge answers beyond a simple judgment made on the given text?"
  },
  "task": {
    "type": "choice",
    "instructions": "Classify the request itself (not its topic).",
    "criteria": {
      "triage": "Judgment or classification of a described situation: urgency, priority, spam/phishing, routing, category, severity",
      "extraction": "Pulling structured data (names, values, dates, amounts, entities) out of provided text",
      "agent": "Conversation, questions needing world knowledge, or any other task"
    }
  }
}"#;

const TRIAGE_JSON: &str = r#"{
  "urgent": { "type": "noul", "instructions": "Does the described situation require immediate action?" },
  "severity": {
    "type": "score",
    "instructions": "How severe is the impact described?",
    "criteria": ["No impact", "Minor", "Major", "Critical"]
  },
  "category": {
    "type": "choice",
    "instructions": "Which category fits the situation?",
    "criteria": {
      "billing": "Payments, invoices, refunds",
      "technical": "Outages, errors, configuration",
      "sales": "Plans, upgrades, leads",
      "support": "Customer problem to solve",
      "other": "Anything else"
    }
  }
}"#;

const FIELDS_JSON: &str = r#"{
  "summary": { "type": "text" },
  "names": { "type": "list", "items": "text" },
  "emails": { "type": "list", "items": "text" },
  "dates": { "type": "list", "items": "text" },
  "amounts": { "type": "list", "items": "number" }
}"#;

enum Route {
    Pass,
    Fwd(Vec<u8>),
    Synth(String),
}

fn user_text(m: &j::V) -> String {
    match m.get("content") {
        Some(j::V::Str(s)) => s.clone(),
        Some(j::V::Arr(a)) => a
            .iter()
            .filter_map(|p| p.get("text").and_then(|x| x.as_str()))
            .collect::<Vec<_>>()
            .join(nl()),
        _ => String::new(),
    }
}

fn last_user_text(msgs: &[j::V]) -> String {
    for m in msgs.iter().rev() {
        if m.get("role").and_then(|r| r.as_str()) == Some("user") {
            return user_text(m);
        }
    }
    String::new()
}

// O campo "tools" do pedido NAO bloqueia: o OpenCode sempre o envia para este
// agente. O portao real e o Clef (needs_agent) + mensagens de tool (meio de loop).
// shortcut: filtro de tools via Clef (padrao 'choice over catalog').
// 1 call no Clef com o catalogo como criteria; mantem top-k com prob >= min.
// Fora disso (desligado, poucas tools, erro, confianca baixa, vazio) = full set.
// So atua no 1o turno (sem tool_calls/tool no historico); o resto nao e tocado.
// shortcut: systemone (Jev via Go) nao usa o envelope success/result do CF;
// answers vem na raiz. curl tem UA propria (libcurl) e passa no bot-management.
fn jev_call(cfg: &Cfg, payload: &str) -> Result<j::V, String> {
    if cfg.tf_jev_key.is_empty() {
        return Err("sem key (configure no painel)".to_string());
    }
    if cfg.tf_session.is_empty() {
        return Err("sem session id (botao gerar no painel)".to_string());
    }
    let out = Command::new("curl")
        .arg("--silent")
        .arg("--show-error")
        .arg("--max-time")
        .arg("45")
        .arg("-X")
        .arg("POST")
        .arg("-H")
        .arg(format!("Authorization: Bearer {}", cfg.tf_jev_key))
        .arg("-H")
        .arg(format!("x-opencode-session: {}", cfg.tf_session))
        .arg("-H")
        .arg("Content-Type: application/json")
        .arg("--data-binary")
        .arg(payload)
        .arg("https://opencode.ai/inference/go/systemone/v1/systemone")
        .output()
        .map_err(|e| format!("curl: {}", e))?;
    if !out.status.success() {
        return Err(format!("curl({}): {}", out.status, String::from_utf8_lossy(&out.stderr)));
    }
    let body = String::from_utf8_lossy(&out.stdout);
    let v = j::parse(&body).map_err(|e| format!("json jev: {}", e))?;
    match v.get("answers") {
        Some(a) => Ok(a.clone()),
        None => Err(format!("jev: {}", body.chars().take(200).collect::<String>())),
    }
}

fn maybe_filter_tools(cfg: &Cfg, v: &j::V, text: &str) -> Option<Vec<u8>> {
    if !cfg.tf_enabled {
        return None;
    }
    let tools = v.get("tools")?.as_arr()?;
    if tools.len() < cfg.tf_min || tools.len() > 60 {
        return None;
    }
    let mut names: Vec<String> = Vec::new();
    let mut crit = String::from("{");
    let mut total = 0usize;
    for (i, t) in tools.iter().enumerate() {
        let f = t.get("function")?;
        let n = f.get("name")?.as_str()?;
        let d = f.get("description").and_then(|x| x.as_str()).unwrap_or("(sem descricao)");
        let dc: String = d.chars().take(200).collect();
        total += n.len() + dc.len();
        if total > 15000 {
            log("tools-filter: catalogo grande demais, full set");
            return None;
        }
        if i > 0 {
            crit.push(',');
        }
        crit.push_str(&j::jstr(n));
        crit.push(':');
        crit.push_str(&j::jstr(&dc));
        names.push(n.to_string());
    }
    crit.push('}');
    let st: String = text.chars().take(4000).collect();
    let q = format!(
        r#"{{"tools":{{"type":"choice","instructions":"Which tools are relevant to handle the user's latest request? Consider all that may be needed, including follow-up steps.","criteria":{}}}}}"#,
        crit
    );
    let a = if cfg.tf_backend == "jev" {
        match jev_call(
            cfg,
            &format!(
                r#"{{"model":{},"state":{},"questions":{}}}"#,
                j::jstr(&cfg.tf_jev_model),
                j::jstr(&st),
                q
            ),
        ) {
            Ok(r) => r,
            Err(e) => {
                log(&format!("tools-filter jev: {}", e));
                return None;
            }
        }
    } else {
        match cf_call(
            cfg,
            &format!("/accounts/{}/ai/run/@cf/{}", cfg.cf_account, cf_id(&cfg.cf_clef)),
            &format!(
                r#"{{"model":{},"state":{},"questions":{}}}"#,
                j::jstr(cf_short(&cf_id(&cfg.cf_clef))),
                j::jstr(&st),
                q
            ),
        ) {
            Ok(r) => r.get("answers").cloned().unwrap_or(j::V::Null),
            Err(e) => {
                log(&format!("tools-filter: {}", e));
                return None;
            }
        }
    };
    let probs = a.get("tools")?.get("probabilities")?;
    let mut scored: Vec<(String, f64)> = names
        .into_iter()
        .map(|n| {
            let p = probs.get(&n).and_then(|x| x.as_f64()).unwrap_or(0.0);
            (n, p)
        })
        .collect();
    scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    let mut keep: Vec<String> = scored
        .iter()
        .take(cfg.tf_top.max(1))
        .filter(|(_, p)| *p >= cfg.tf_prob)
        .map(|(n, _)| n.clone())
        .collect();
    if keep.is_empty() {
        // shortcut: em vez de tirar tudo (trava o turno se o Clef errar),
        // mantem so a melhor candidata.
        if let Some((n, _)) = scored.first() {
            keep.push(n.clone());
        } else {
            return None;
        }
    }
    if keep.len() >= tools.len() {
        return None;
    }
    let mut kept_objs: Vec<j::V> = Vec::new();
    for t in tools.iter() {
        let n = t.get("function").and_then(|f| f.get("name")).and_then(|x| x.as_str()).unwrap_or("");
        if keep.iter().any(|k| k == n) {
            kept_objs.push(t.clone());
        }
    }
    let mut nv = v.clone();
    if let j::V::Obj(mut pairs) = nv {
        for (k, val) in pairs.iter_mut() {
            if k == "tools" {
                *val = j::V::Arr(kept_objs.clone());
                break;
            }
        }
        nv = j::V::Obj(pairs);
    }
    log(&format!("tools-filter: {}/{} tools", kept_objs.len(), tools.len()));
    bump(&TOOLS_FILT);
    Some(j::ser(&nv).into_bytes())
}

fn effort_desc(level: &str) -> &'static str {
    match level {
        "minimal" => "Trivial: greetings, single facts, yes/no answers",
        "low" => "Simple well-defined questions and short tasks",
        "medium" => "Normal coding tasks and multi-step reasoning",
        "high" => "Complex debugging, architecture, hard trade-offs",
        "xhigh" => "Maximum difficulty, deep analysis, novel problems",
        _ => "A reasoning effort level",
    }
}

// shortcut: classifica o esforco necessario e injeta reasoning_effort
// (sempre sobrescreve, por decisao do usuario). So atua nos niveis
// declarados no perfil; vazio = nao injeta (ex: qwen local).
fn maybe_effort(cfg: &Cfg, text: &str) -> Option<String> {
    if !cfg.ef_enabled {
        return None;
    }
    let levels: Vec<String> = cfg
        .effort_levels
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if levels.is_empty() {
        return None;
    }
    if levels.len() == 1 {
        return Some(levels[0].clone());
    }
    let mut crit = String::from("{");
    for (i, l) in levels.iter().enumerate() {
        if i > 0 {
            crit.push(',');
        }
        crit.push_str(&j::jstr(l));
        crit.push(':');
        crit.push_str(&j::jstr(effort_desc(l)));
    }
    crit.push('}');
    let st: String = text.chars().take(4000).collect();
    let q = format!(
        r#"{{"effort":{{"type":"choice","instructions":"How much reasoning effort does the user's latest request need?","criteria":{}}}}}"#,
        crit
    );
    let a = match cf_call(
        cfg,
        &format!("/accounts/{}/ai/run/@cf/{}", cfg.cf_account, cf_id(&cfg.cf_clef)),
        &format!(
            r#"{{"model":{},"state":{},"questions":{}}}"#,
            j::jstr(cf_short(&cf_id(&cfg.cf_clef))),
            j::jstr(&st),
            q
        ),
    ) {
        Ok(r) => r.get("answers").cloned().unwrap_or(j::V::Null),
        Err(e) => {
            log(&format!("effort: {}", e));
            return None;
        }
    };
    let e = a.get("effort")?;
    if e.get("confidence").and_then(|x| x.as_f64()).unwrap_or(0.0) < cfg.ef_prob {
        return None;
    }
    let choice = e.get("choice")?.as_str()?;
    if levels.iter().any(|l| l == choice) {
        Some(choice.to_string())
    } else {
        None
    }
}

fn route(cfg: &Cfg, raw: &str) -> Route {
    let v = match j::parse(raw) {
        Ok(v) => v,
        Err(_) => {
            bump(&PASS);
            return Route::Pass;
        }
    };
    let msgs = match v.get("messages").and_then(|m| m.as_arr()) {
        Some(m) => m.to_vec(),
        None => {
            bump(&PASS);
            return Route::Pass;
        }
    };
    for m in &msgs {
        if m.get("role").and_then(|r| r.as_str()) == Some("tool") || m.get("tool_calls").is_some() {
            bump(&PASS);
            return Route::Pass;
        }
    }
    let text = last_user_text(&msgs);
    if text.is_empty() || text.chars().count() > cfg.max_chars {
        bump(&PASS);
        return Route::Pass;
    }
    if cfg.cf_account.is_empty() {
        bump(&FALLBACK);
        return Route::Pass;
    }
    let state = j::jstr(&text);
    let clef_id = cf_id(&cfg.cf_clef);
    let clairic_id = cf_id(&cfg.cf_clairic);
    let clef_path = format!("/accounts/{}/ai/run/@cf/{}", cfg.cf_account, clef_id);
    let clairic_path = format!(
        "/accounts/{}/ai/run/@cf/{}",
        cfg.cf_account, clairic_id
    );
    let clef_m = cf_short(&clef_id).to_string();
    let clairic_m = cf_short(&clairic_id).to_string();
    let a = match cf_call(
        cfg,
        &clef_path,
        &format!(
            r#"{{"model":{},"state":{},"questions":{}}}"#,
            j::jstr(&clef_m),
            state,
            QUESTIONS_JSON
        ),
    ) {
        Ok(r) => r.get("answers").cloned().unwrap_or(j::V::Null),
        Err(e) => {
            log(&format!("clef: {}", e));
            bump(&FALLBACK);
            return Route::Pass;
        }
    };
    let needs = a
        .get("needs_agent")
        .and_then(|x| x.get("noul"))
        .and_then(|x| x.as_f64())
        .unwrap_or(1.0);
    let task = a.get("task").cloned().unwrap_or(j::V::Null);
    let kind = task
        .get("choice")
        .and_then(|x| x.as_str())
        .unwrap_or("agent")
        .to_string();
    let conf = task
        .get("confidence")
        .and_then(|x| x.as_f64())
        .unwrap_or(0.0);
    log(&format!(
        "route: needs_agent={:.2} task={} conf={:.2}",
        needs, kind, conf
    ));
    if needs >= cfg.conf || kind == "agent" || conf < cfg.conf {
        if kind == "agent" {
            bump(&PASS);
            let mut nb: Option<Vec<u8>> = maybe_filter_tools(cfg, &v, &text);
            let src: Vec<u8> = nb.clone().unwrap_or_else(|| raw.as_bytes().to_vec());
            if let Some(lvl) = maybe_effort(cfg, &text) {
                if let Ok(j::V::Obj(mut pairs)) = j::parse(&String::from_utf8_lossy(&src)) {
                    pairs.retain(|(k, _)| k != "reasoning_effort");
                    pairs.push(("reasoning_effort".to_string(), j::V::Str(lvl.clone())));
                    log(&format!("effort: {}", lvl));
                    bump(&EFFORT);
                    nb = Some(j::ser(&j::V::Obj(pairs)).into_bytes());
                }
            }
            if let Some(b) = nb {
                return Route::Fwd(b);
            }
        } else {
            bump(&FALLBACK);
        }
        return Route::Pass;
    }
    if kind == "extraction" {
        match cf_call(
            cfg,
            &clairic_path,
            &format!(
                r#"{{"model":{},"state":{},"fields":{}}}"#,
                j::jstr(&clairic_m),
                state,
                FIELDS_JSON
            ),
        ) {
            Ok(r) => {
                bump(&EXTRACT);
                Route::Synth(render_extraction(r.get("answers").unwrap_or(&j::V::Null)))
            }
            Err(e) => {
                log(&format!("clairic: {}", e));
                bump(&FALLBACK);
                Route::Pass
            }
        }
    } else {
        match cf_call(
            cfg,
            &clef_path,
            &format!(
                r#"{{"model":{},"state":{},"questions":{}}}"#,
                j::jstr(&clef_m),
                state,
                TRIAGE_JSON
            ),
        ) {
            Ok(r) => {
                bump(&TRIAGE);
                Route::Synth(render_triage(r.get("answers").unwrap_or(&j::V::Null)))
            }
            Err(e) => {
                log(&format!("clef triage: {}", e));
                bump(&FALLBACK);
                Route::Pass
            }
        }
    }
}

fn render_triage(a: &j::V) -> String {
    let urgent = a
        .get("urgent")
        .and_then(|x| x.get("noul"))
        .and_then(|x| x.as_f64())
        .unwrap_or(0.0);
    let sev = a.get("severity").unwrap_or(&j::V::Null);
    let score = sev.get("score").and_then(|x| x.as_f64()).unwrap_or(0.0);
    let conf = sev.get("confidence").and_then(|x| x.as_f64()).unwrap_or(0.0);
    let level = sev
        .get("legend")
        .and_then(|l| l.get(&format!("{}", (score + 0.5).floor() as i64)))
        .and_then(|x| x.as_str())
        .unwrap_or("n/d")
        .to_string();
    let cat = a.get("category").unwrap_or(&j::V::Null);
    let choice = cat
        .get("choice")
        .and_then(|x| x.as_str())
        .unwrap_or("n/d")
        .to_string();
    let cconf = cat.get("confidence").and_then(|x| x.as_f64()).unwrap_or(0.0);
    let lines: Vec<String> = vec![
        "Triage (Clef)".to_string(),
        format!(
            "  - Urgente: {} ({:.0}%)",
            if urgent >= 0.5 { "sim" } else { "nao" },
            urgent * 100.0
        ),
        format!(
            "  - Severidade: {} ({:.1}/3, confianca {:.0}%)",
            level,
            score,
            conf * 100.0
        ),
        format!("  - Categoria: {} ({:.0}%)", choice, cconf * 100.0),
    ];
    lines.join(nl())
}

fn render_extraction(a: &j::V) -> String {
    // o Clairic real envolve cada campo em {value, confidence, valid}; aceita tambem valor nu
    let val = |k: &str| -> Option<j::V> {
        let f = a.get(k)?;
        if let Some(v) = f.get("value") {
            Some(v.clone())
        } else {
            Some(f.clone())
        }
    };
    let mut parts: Vec<String> = Vec::new();
    if let Some(sv) = val("summary") {
        if let Some(s) = sv.as_str() {
            if !s.trim().is_empty() {
                parts.push(format!("resumo: {}", s));
            }
        }
    }
    for (k, label) in [
        ("names", "nomes"),
        ("emails", "e-mails"),
        ("dates", "datas"),
        ("amounts", "valores"),
    ] {
        let lv = val(k);
        if let Some(arr) = lv.as_ref().and_then(|x| x.as_arr()) {
            let items: Vec<String> = arr
                .iter()
                .map(|x| {
                    if let Some(s) = x.as_str() {
                        s.to_string()
                    } else if let Some(n) = x.as_f64() {
                        format!("{}", n)
                    } else {
                        format!("{:?}", x)
                    }
                })
                .collect();
            if !items.is_empty() {
                parts.push(format!("{}: {}", label, items.join(", ")));
            }
        }
    }
    if parts.is_empty() {
        "Nada estruturado extraido (Clairic).".to_string()
    } else {
        "Extracao (Clairic)".to_string() + nl() + &parts.join(nl())
    }
}

// ------------------------------- HTTP -----------------------------------

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn header_value(head: &str, name: &str) -> Option<String> {
    let n = name.to_ascii_lowercase();
    head.lines().find_map(|l| {
        let mut p = l.splitn(2, ':');
        let k = p.next()?.trim().to_ascii_lowercase();
        if k == n {
            p.next().map(|v| v.trim().to_string())
        } else {
            None
        }
    })
}

fn read_request(st: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 16384];
    loop {
        match st.read(&mut tmp) {
            Ok(0) => {
                if let Some(pos) = find_sub(&buf, HDR_END) {
                    let he = pos + 4;
                    let head = String::from_utf8_lossy(&buf[..he]).to_string();
                    return Some((head, buf[he..].to_vec()));
                }
                return None;
            }
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = find_sub(&buf, HDR_END) {
                    let he = pos + 4;
                    let head = String::from_utf8_lossy(&buf[..he]).to_string();
                    let cl = header_value(&head, "content-length")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    let mut body = buf[he..].to_vec();
                    while body.len() < cl {
                        match st.read(&mut tmp) {
                            Ok(0) => break,
                            Ok(m) => body.extend_from_slice(&tmp[..m]),
                            Err(_) => return None,
                        }
                    }
                    body.truncate(cl);
                    return Some((head, body));
                }
                if buf.len() > (1 << 20) {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
}

fn reply(st: &mut TcpStream, status: u16, ct: &str, body: &[u8]) {
    log(&format!(
        "reply: status={} body_len={} total={}",
        status,
        body.len(),
        0
    ));
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        502 => "Bad Gateway",
        _ => "OK",
    };
    let mut hdr = String::new();
    hdr.push_str(&format!("HTTP/1.1 {} {}{}", status, reason, c()));
    hdr.push_str(&format!("Content-Type: {}{}", ct, c()));
    hdr.push_str(&format!("Content-Length: {}{}", body.len(), c()));
    hdr.push_str(&format!("Connection: close{}", c()));
    hdr.push_str(c());
    let mut out: Vec<u8> = hdr.into_bytes();
    out.extend_from_slice(body);
    let w = st.write_all(&out);
    log(&format!(
        "reply: write_all total={} ok={}",
        out.len(),
        w.is_ok()
    ));
    if w.is_err() {
        let _ = st.shutdown(std::net::Shutdown::Both);
    }
}

fn stream_header(st: &mut TcpStream, ct: &str) {
    let mut out = String::new();
    out.push_str(&format!("HTTP/1.1 200 OK{}", c()));
    out.push_str(&format!("Content-Type: {}{}", ct, c()));
    out.push_str(&format!("Connection: close{}", c()));
    out.push_str(c());
    let _ = st.write_all(out.as_bytes());
    let _ = st.flush();
}

// shortcut: remap textual do primeiro "model" do body; o OpenCode sempre envia
// o campo, entao basta trocar o valor quando upstream_model esta configurado.
fn remap_model(body: &[u8], model: &str) -> Vec<u8> {
    if model.is_empty() {
        return body.to_vec();
    }
    let key = b"\"model\"";
    let k = match find_sub(body, key) {
        Some(k) => k,
        None => return body.to_vec(),
    };
    let mut i = k + key.len();
    while i < body.len() && matches!(body[i], b' ' | b'\t' | b'\r' | b'\n' | b':') {
        i += 1;
    }
    if i >= body.len() || body[i] != b'"' {
        return body.to_vec();
    }
    let mut j = i + 1;
    while j < body.len() && body[j] != b'"' {
        if body[j] == b'\\' {
            j += 1;
        }
        j += 1;
    }
    if j >= body.len() {
        return body.to_vec();
    }
    let mut v = Vec::with_capacity(body.len());
    v.extend_from_slice(&body[..i]);
    v.push(b'"');
    v.extend_from_slice(model.as_bytes());
    v.extend_from_slice(&body[j..]);
    v
}

fn passthrough(st: &mut TcpStream, cfg: &Cfg, body: &[u8], stream: bool) {
    passthrough_to(
        st,
        cfg,
        &format!("{}/chat/completions", cfg.upstream),
        body,
        "POST",
        stream,
    )
}

fn passthrough_to(st: &mut TcpStream, cfg: &Cfg, url: &str, body: &[u8], method: &str, stream: bool) {
    use std::process::Stdio;
    let fwd = remap_model(body, &cfg.upstream_model);
    let mut cmd = Command::new("curl");
    cmd.arg("--silent")
        .arg("--max-time")
        .arg("600")
        .arg("-X")
        .arg(method)
        .arg("-H")
        .arg("Content-Type: application/json");
    if !cfg.upstream_key.is_empty() {
        cmd.arg("-H")
            .arg(format!("Authorization: Bearer {}", cfg.upstream_key));
    }
    // shortcut: Go (zen/go) exige x-opencode-session; pros demais e header inofensivo.
    if !cfg.upstream_session.is_empty() {
        cmd.arg("-H")
            .arg(format!("x-opencode-session: {}", cfg.upstream_session));
    }
    let mut child = match cmd
        .arg("--data-binary")
        .arg("@-")
        .arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            reply(
                st,
                502,
                "application/json",
                format!(r#"{{"error":{}}}"#, j::jstr(&e.to_string())).as_bytes(),
            );
            return;
        }
    };
    {
        let mut si = child.stdin.take().unwrap();
        if si.write_all(&fwd).is_err() {
            let _ = child.kill();
            reply(st, 502, "application/json", r#"{"error":"upstream"}"#.as_bytes());
            return;
        }
    }
    let mut so = child.stdout.take().unwrap();
    let mut buf = [0u8; 8192];
    // shortcut: status HTTP do upstream nao propagado (200 em sucesso, 502 se o curl
    // falha); ok pois o unico cliente e o OpenCode e o upstream e o llama.cpp local.
    match so.read(&mut buf) {
        Ok(0) => {
            reply(
                st,
                502,
                "application/json",
                r#"{"error":"upstream sem resposta"}"#.as_bytes(),
            );
        }
        Ok(n) => {
            stream_header(st, if stream { "text/event-stream" } else { "application/json" });
            let _ = st.write_all(&buf[..n]);
            let _ = st.flush();
            loop {
                match so.read(&mut buf) {
                    Ok(0) => break,
                    Ok(m) => {
                        if st.write_all(&buf[..m]).is_err() {
                            break;
                        }
                        if st.flush().is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        Err(_) => {
            reply(st, 502, "application/json", r#"{"error":"upstream"}"#.as_bytes());
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = st.shutdown(std::net::Shutdown::Both);
}

fn synth(st: &mut TcpStream, model: &str, text: &str, stream: bool) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let cid = format!("chatcmpl-{:x}{:x}", now.as_secs(), now.subsec_nanos());
    let created = now.as_secs();
    if !stream {
        let body = format!(
            r#"{{"id":{},"object":"chat.completion","created":{},"model":{},"choices":[{{"index":0,"message":{{"role":"assistant","content":{}}},"finish_reason":"stop"}}],"usage":{{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}}}"#,
            j::jstr(&cid),
            created,
            j::jstr(model),
            j::jstr(text)
        );
        reply(st, 200, "application/json", body.as_bytes());
        return;
    }
    stream_header(st, "text/event-stream");
    let chars: Vec<char> = text.chars().collect();
    let mut first = true;
    let mut i = 0;
    if chars.is_empty() {
        sse_chunk(st, &cid, created, model, &mut first, Some(""), None);
    }
    while i < chars.len() {
        let end = (i + 120).min(chars.len());
        let s: String = chars[i..end].iter().map(|x| *x).collect();
        sse_chunk(st, &cid, created, model, &mut first, Some(s.as_str()), None);
        i = end;
    }
    sse_chunk(st, &cid, created, model, &mut first, None, Some("stop"));
    let mut done = b"data: [DONE]".to_vec();
    done.extend_from_slice(CRLF);
    done.extend_from_slice(CRLF);
    let _ = st.write_all(&done);
    let _ = st.flush();
    let _ = st.shutdown(std::net::Shutdown::Both);
}

fn sse_chunk(
    st: &mut TcpStream,
    cid: &str,
    created: u64,
    model: &str,
    first: &mut bool,
    content: Option<&str>,
    fin: Option<&str>,
) {
    let delta = if *first {
        *first = false;
        format!(
            r#"{{"role":"assistant","content":{}}}"#,
            j::jstr(content.unwrap_or(""))
        )
    } else if fin.is_none() {
        format!(r#"{{"content":{}}}"#, j::jstr(content.unwrap_or("")))
    } else {
        "{}".to_string()
    };
    let finj = match fin {
        Some(f) => format!("{}{}{}", 34 as char, f, 34 as char),
        None => "null".to_string(),
    };
    let c = format!(
        r#"{{"id":{},"object":"chat.completion.chunk","created":{},"model":{},"choices":[{{"index":0,"delta":{},"finish_reason":{}}}]}}"#,
        j::jstr(cid),
        created,
        j::jstr(model),
        delta,
        finj
    );
    let mut out = b"data: ".to_vec();
    out.extend_from_slice(c.as_bytes());
    // shortcut: evento SSE exige linha em branco como terminador; sem ela,
    // parsers estritos (SDKs OpenAI) nunca despacham os chunks.
    out.extend_from_slice(CRLF);
    out.extend_from_slice(CRLF);
    let _ = st.write_all(&out);
    let _ = st.flush();
}

const MODELS: &str = r#"{"object":"list","data":[{"id":"clef-router","object":"model","created":0,"owned_by":"clef-router"}]}"#;

fn html_esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            _ => o.push(ch),
        }
    }
    o
}

// shortcut: parser minimo de application/x-www-form-urlencoded (suficiente p/ o painel local).
fn form_decode(body: &[u8]) -> Vec<(String, String)> {
    fn dec(s: &str) -> String {
        let mut o = Vec::with_capacity(s.len());
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'+' {
                o.push(b' ');
                i += 1;
            } else if b[i] == b'%' && i + 2 < b.len() + 1 {
                let h = |c: u8| -> Option<u8> {
                    match c {
                        b'0'..=b'9' => Some(c - b'0'),
                        b'a'..=b'f' => Some(c - b'a' + 10),
                        b'A'..=b'F' => Some(c - b'A' + 10),
                        _ => None,
                    }
                };
                if i + 2 < b.len() {
                    if let (Some(hi), Some(lo)) = (h(b[i + 1]), h(b[i + 2])) {
                        o.push(hi * 16 + lo);
                        i += 3;
                        continue;
                    }
                }
                o.push(b[i]);
                i += 1;
            } else {
                o.push(b[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&o).into_owned()
    }
    String::from_utf8_lossy(body)
        .split('&')
        .filter_map(|p| {
            let mut kv = p.splitn(2, '=');
            Some((dec(kv.next()?), dec(kv.next().unwrap_or(""))))
        })
        .collect()
}

fn panel_html(cfg: &Cfg) -> String {
    let e = html_esc;
    let mut opts = String::new();
    for (n, pr) in &cfg.upstream_profiles {
        opts.push_str(&format!(
            "<option value=\"{n}\"{mysel} data-base=\"{b}\" data-key=\"{k}\" data-model=\"{m}\" data-session=\"{ss}\" data-efforts=\"{ef}\">{lbl}</option>",
            n = e(n),
            mysel = if *n == cfg.upstream_profile { " selected" } else { "" },
            b = e(&pr.base),
            k = e(&pr.key),
            m = e(&pr.model),
            ss = e(&pr.session),
            ef = e(&pr.efforts),
            lbl = e(n)
        ));
    }
    let stats = format!(
        "triagem {} · extração {} · passthrough {} · fallback {} · tools-clef {} · effort {}",
        TRIAGE.load(Ordering::Relaxed),
        EXTRACT.load(Ordering::Relaxed),
        PASS.load(Ordering::Relaxed),
        FALLBACK.load(Ordering::Relaxed),
        TOOLS_FILT.load(Ordering::Relaxed),
        EFFORT.load(Ordering::Relaxed)
    );
    format!(
        r#"<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Clef Router</title><style>body{{font-family:system-ui,sans-serif;max-width:640px;margin:2em auto;padding:0 1em;color:#222}}section{{border:1px solid #ccc;border-radius:8px;padding:1em;margin-bottom:1em}}h2{{margin-top:0;font-size:1.1em}}label{{display:block;margin:.5em 0}}input,select{{width:100%;box-sizing:border-box;padding:.4em}}button{{padding:.6em 1.5em;font-size:1em}}input[type=checkbox]{{width:auto}}p.hint{{font-size:.85em;color:#555}}.row{{display:flex;gap:1em}}.row label{{flex:1}}.keywrap{{display:flex;gap:.3em}}.keywrap input{{flex:1}}.keywrap button{{width:auto;padding:.4em .7em}}</style></head><body><h1>Clef Router <small style="font-weight:normal">:8090</small></h1><form method="post" action="/save"><section><h2>Upstream (fallback + agent)</h2><label>Perfil<select name="upstream_profile" onchange="profApply(this)">{opts}</select></label><label>Base URL<input name="upstream" value="{up}"></label><label>API key<span class="keywrap"><input type="password" name="upstream_key" value="{uk}" autocomplete="off"><button type="button" onclick="toggleKey('upstream_key',this)">👁</button></span></label><label>Model override (vazio = usa o model do cliente)<input name="upstream_model" value="{um}" placeholder="ex: gpt-4o-mini"></label><label>Session ID (exigido pelo Go)<span class="keywrap"><input name="upstream_session" value="{us}" placeholder="vazio = nao envia" autocomplete="off"><button type="button" onclick="this.form.elements.namedItem('upstream_session').value=crypto.randomUUID()">gerar</button></span></label><div class="row"><label>Novo perfil (salva os campos acima)<input name="save_profile_as" placeholder="ex: openai" autocomplete="off"></label></div><label>Effort levels (vazio = nao injeta)<input name="effort_levels" value="{el}" placeholder="minimal,low,medium,high,xhigh"></label><p class="hint">Trocar o perfil e Salvar aplica os valores salvos. Editar os campos e Salvar atualiza o perfil atual. OpenAI: https://api.openai.com/v1 + key + model. Claude: via OpenRouter https://openrouter.ai/api/v1 + model anthropic/claude-… (a API nativa da Anthropic nao e OpenAI-compatible). Local llama.cpp: sem key e sem override.</p></section><section><h2>Cloudflare (Clef / Clairic)</h2><label>Account ID<input name="cf_account" value="{acc}"></label><label>API token<span class="keywrap"><input type="password" name="cf_token" value="{tok}" autocomplete="off"><button type="button" onclick="toggleKey('cf_token',this)">👁</button></span></label><label>Base (vazio = padrao)<input name="cf_base" value="{base}"></label><div class="row"><label>Clef model<input type="text" name="cf_clef" value="{cm}" placeholder="clef ou clef-flash"></label><label>Clairic model<input type="text" name="cf_clairic" value="{lm}" placeholder="clairic ou clairic-flash"></label></div><p class="hint">Digite o nome curto ou o id completo @cf/….</p></section><section><h2>Roteamento</h2><div class="row"><label>confidence (0..1)<input name="confidence" value="{cf}"></label><label>max_simple_chars<input name="max_simple_chars" value="{mc}"></label></div><p class="hint">Abaixo da confidence, ou com tools / texto longo / erro do CF, cai no upstream.</p></section><section><h2>Filtro de tools</h2><label><input type="checkbox" name="tf_enabled" value="1"{chk}> Ativo</label><label>Motor<select name="tf_backend" onchange="tfBackend(this)"><option value="clef"{selc}>Clef (neurons CF)</option><option value="jev"{selj}>Jev (quota Go)</option></select></label><span id="jevbox"{jbd}><label>Model<input type="text" name="tf_jev_model" value="{jm}"></label><label>Jev key<span class="keywrap"><input type="password" name="tf_jev_key" value="{jk}" autocomplete="off"><button type="button" onclick="toggleKey('tf_jev_key',this)">👁</button></span></label><label>Session ID<span class="keywrap"><input name="tf_session" value="{ts}" autocomplete="off"><button type="button" onclick="this.form.elements.namedItem('tf_session').value=crypto.randomUUID()">gerar</button></span></label></span><div class="row"><label>mín. tools<input name="tf_min" value="{tm}"></label><label>top-k<input name="tf_top" value="{tt}"></label><label>prob mínima<input name="tf_prob" value="{tp}"></label></div><p class="hint">Com N tools ou mais, o Clef escolhe as relevantes antes de chamar o upstream. Confiança baixa ou erro = manda todas.</p></section><section><h2>Effort (reasoning)</h2><label><input type="checkbox" name="ef_enabled" value="1"{echk}> Ativo</label><div class="row"><label>prob mínima<input name="ef_prob" value="{ep}"></label></div><p class="hint">Classifica o esforço e sobrescreve reasoning_effort (só nos níveis do perfil).</p></section><button>Salvar (aplica na hora)</button> <button name="delete_profile" value="1">Excluir perfil</button></form><section><h2>Estado</h2><p>{st}</p><p class="hint">listen {li} (fixo — p/ trocar edite o config.json e restarte). <a href="/health">/health</a> · <a href="/v1/models">/v1/models</a></p></section><script>function toggleKey(n,b){{var i=b.form.elements.namedItem(n);if(!i)return;i.type=i.type==="password"?"text":"password";b.textContent=i.type==="password"?"\uD83D\uDC41":"\uD83D\uDE48";}}function profApply(s){{var o=s.options[s.selectedIndex];if(!o||!o.dataset)return;var q=function(n){{return s.form.elements.namedItem(n);}};var b=q("upstream"),k=q("upstream_key"),m=q("upstream_model"),u=q("upstream_session"),w=q("effort_levels");if(b)b.value=o.dataset.base||"";if(k)k.value=o.dataset.key||"";if(m)m.value=o.dataset.model||"";if(u)u.value=o.dataset.session||"";if(w)w.value=o.dataset.efforts||"";}}function tfBackend(s){{var b=document.getElementById('jevbox');if(b)b.style.display=s.value==='jev'?'':'none';}}</script></body></html>"#,
        opts = opts,
        up = e(&cfg.upstream),
        uk = e(&cfg.upstream_key),
        um = e(&cfg.upstream_model),
        us = e(&cfg.upstream_session),
        acc = e(&cfg.cf_account),
        tok = e(&cfg.cf_token),
        base = e(&cfg.cf_base),
        cm = e(&cfg.cf_clef),
        lm = e(&cfg.cf_clairic),
        cf = cfg.conf,
        mc = cfg.max_chars,
        chk = if cfg.tf_enabled { " checked" } else { "" },
        echk = if cfg.ef_enabled { " checked" } else { "" },
        ep = cfg.ef_prob,
        el = e(&cfg.effort_levels),
        selc = if cfg.tf_backend == "jev" { "" } else { " selected" },
        selj = if cfg.tf_backend == "jev" { " selected" } else { "" },
        jbd = if cfg.tf_backend == "jev" { "" } else { " style=\"display:none\"" },
        jm = e(&cfg.tf_jev_model),
        jk = e(&cfg.tf_jev_key),
        ts = e(&cfg.tf_session),
        tm = cfg.tf_min,
        tt = cfg.tf_top,
        tp = cfg.tf_prob,
        st = e(&stats),
        li = e(&cfg.listen),
    )
}

fn save_panel(body: &[u8]) -> Result<(), String> {
    let f = form_decode(body);
    let g = |k: &str| {
        f.iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.trim().to_string())
            .unwrap_or_default()
    };
    let conf: f64 = g("confidence")
        .parse()
        .map_err(|_| "confidence invalido (0..1)".to_string())?;
    if !(0.0..=1.0).contains(&conf) {
        return Err("confidence fora de 0..1".to_string());
    }
    let maxc: usize = g("max_simple_chars")
        .parse()
        .map_err(|_| "max_simple_chars invalido".to_string())?;
    let tf_en = f.iter().any(|(n, _)| n == "tf_enabled");
    let tf_min: usize = g("tf_min").parse().map_err(|_| "tf min_tools invalido".to_string())?;
    let tf_top: usize = g("tf_top").parse().map_err(|_| "tf top_k invalido".to_string())?;
    let tf_prob: f64 = g("tf_prob").parse().map_err(|_| "tf min_prob invalido".to_string())?;
    if !(0.0..=1.0).contains(&tf_prob) {
        return Err("tf min_prob fora de 0..1".to_string());
    }
    let tf_be_s = g("tf_backend");
    let tf_be: &str = if tf_be_s == "jev" { "jev" } else { "clef" };
    let tf_jm_s = g("tf_jev_model");
    let tf_jm: &str = if tf_jm_s.is_empty() { "jev-1.14" } else { &tf_jm_s };
    let ef_en = f.iter().any(|(n, _)| n == "ef_enabled");
    let ef_prob: f64 = g("ef_prob").parse().map_err(|_| "ef min_prob invalido".to_string())?;
    if !(0.0..=1.0).contains(&ef_prob) {
        return Err("ef min_prob fora de 0..1".to_string());
    }
    let old = cfg_live();
    let mut sel = g("upstream_profile");
    if sel.is_empty() {
        sel = "local".to_string();
    }
    let mut profiles = old.upstream_profiles.clone();
    let mut up = g("upstream");
    let mut uk = g("upstream_key");
    let mut um = g("upstream_model");
    let mut uss = g("upstream_session");
    let mut uef = g("effort_levels");
    if f.iter().any(|(n, _)| n == "delete_profile") {
        if sel == "local" {
            return Err("perfil local nao pode ser excluido".to_string());
        }
        let i = profiles.iter().position(|(n, _)| n == &sel).ok_or_else(|| "perfil nao existe".to_string())?;
        profiles.remove(i);
        sel = "local".to_string();
        let (_, loc) = profiles.iter().find(|(n, _)| n == "local").expect("local");
        up = loc.base.clone();
        uk = loc.key.clone();
        um = loc.model.clone();
        uss = loc.session.clone();
        uef = loc.efforts.clone();
    } else {
        let newname = g("save_profile_as");
        if !newname.is_empty() {
            match profiles.iter_mut().find(|(n, _)| n == &newname) {
                Some((_, pr)) => { pr.base = up.clone(); pr.key = uk.clone(); pr.model = um.clone(); pr.session = uss.clone(); pr.efforts = uef.clone(); }
                None => profiles.push((newname.clone(), UpstreamProfile { base: up.clone(), key: uk.clone(), model: um.clone(), session: uss.clone(), efforts: uef.clone() })),
            }
            sel = newname;
        } else if sel != old.upstream_profile {
            let (_, pr) = profiles.iter().find(|(n, _)| n == &sel).ok_or_else(|| "perfil nao existe".to_string())?;
            up = pr.base.clone();
            uk = pr.key.clone();
            um = pr.model.clone();
            uss = pr.session.clone();
            uef = pr.efforts.clone();
        } else if let Some((_, pr)) = profiles.iter_mut().find(|(n, _)| n == &sel) {
            pr.base = up.clone();
            pr.key = uk.clone();
            pr.model = um.clone();
            pr.session = uss.clone();
            pr.efforts = uef.clone();
        } else {
            profiles.push((sel.clone(), UpstreamProfile { base: up.clone(), key: uk.clone(), model: um.clone(), session: uss.clone(), efforts: uef.clone() }));
        }
    }
    let mut pj = String::from("{");
    for (i, (n, pr)) in profiles.iter().enumerate() {
        if i > 0 {
            pj.push(',');
        }
        pj.push_str(&format!(
            "\n    {}: {{\"base\": {}, \"key\": {}, \"model\": {}, \"session\": {}, \"efforts\": {}}}",
            j::jstr(n),
            j::jstr(&pr.base),
            j::jstr(&pr.key),
            j::jstr(&pr.model),
            j::jstr(&pr.session),
            j::jstr(&pr.efforts)
        ));
    }
    pj.push_str("\n  }");
    let clef_m = g("cf_clef");
    let clef_m = if clef_m.is_empty() { "clef" } else { &clef_m };
    let clairic_m = g("cf_clairic");
    let clairic_m = if clairic_m.is_empty() { "clairic" } else { &clairic_m };
    let json = format!(
        "{{\n  \"listen\": {},\n  \"upstream\": {},\n  \"upstream_key\": {},\n  \"upstream_model\": {},\n  \"upstream_session\": {},\n  \"upstream_profile\": {},\n  \"upstream_profiles\": {},\n  \"cloudflare\": {{\n    \"account_id\": {},\n    \"token\": {},\n    \"base\": {},\n    \"clef_model\": {},\n    \"clairic_model\": {}\n  }},\n  \"confidence\": {},\n  \"max_simple_chars\": {},\n  \"tool_filter\": {{\"enabled\": {}, \"min_tools\": {}, \"top_k\": {}, \"min_prob\": {}, \"backend\": {}, \"jev_key\": {}, \"jev_model\": {}, \"session\": {}}},\n  \"effort_levels\": {},\n  \"effort\": {{\"enabled\": {}, \"min_prob\": {}}}\n}}\n",
        j::jstr(&old.listen),
        j::jstr(&up),
        j::jstr(&uk),
        j::jstr(&um),
        j::jstr(&uss),
        j::jstr(&sel),
        pj,
        j::jstr(&g("cf_account")),
        j::jstr(&g("cf_token")),
        j::jstr(&g("cf_base")),
        j::jstr(clef_m),
        j::jstr(clairic_m),
        conf,
        maxc,
        if tf_en { "true" } else { "false" },
        tf_min,
        tf_top,
        tf_prob,
        j::jstr(tf_be),
        j::jstr(&g("tf_jev_key")),
        j::jstr(tf_jm),
        j::jstr(&g("tf_session")),
        j::jstr(&uef),
        if ef_en { "true" } else { "false" },
        ef_prob
    );
    j::parse(&json).map_err(|e| format!("json gerado invalido: {}", e))?;
    std::fs::write(cfg_path(), &json).map_err(|e| format!("escrever config: {}", e))?;
    match CFG.get() {
        Some(lock) => {
            *lock.write().map_err(|_| "lock".to_string())? = load_cfg();
            Ok(())
        }
        None => Err("router nao inicializado".to_string()),
    }
}

fn handle(mut st: TcpStream) {
    let cfg_owned = cfg_live();
    let cfg = &cfg_owned;
    let (head, body) = match read_request(&mut st) {
        Some(x) => x,
        None => {
            log("handle: read_request None");
            return;
        }
    };
    let mut it = head.lines();
    let first = it.next().unwrap_or("");
    let mut p = first.split_whitespace();
    let method = p.next().unwrap_or("");
    let path = p.next().unwrap_or("/");
    if !path.starts_with("/health") {
        log(&format!("req {} {} body_len={}", method, path, body.len()));
    }

    if method == "GET" && path.starts_with("/health") {
        let acc = if cfg.cf_account.is_empty() {
            "null".to_string()
        } else {
            j::jstr(&cfg.cf_account)
        };
        let body = format!(
            r#"{{"ok":true,"upstream":{},"upstream_model":{},"has_upstream_key":{},"upstream_profile":{},"cf_account":{},"clef_model":{},"clairic_model":{},"stats":{{"clef_triage":{},"clef_extraction":{},"passthrough":{},"fallback":{},"tools_filtered":{},"tools_backend":{},"effort":{}}}}}"#,
            j::jstr(&cfg.upstream),
            j::jstr(&cfg.upstream_model),
            !cfg.upstream_key.is_empty(),
            j::jstr(&cfg.upstream_profile),
            acc,
            j::jstr(&cfg.cf_clef),
            j::jstr(&cfg.cf_clairic),
            TRIAGE.load(Ordering::Relaxed),
            EXTRACT.load(Ordering::Relaxed),
            PASS.load(Ordering::Relaxed),
            FALLBACK.load(Ordering::Relaxed),
            TOOLS_FILT.load(Ordering::Relaxed),
            j::jstr(&cfg.tf_backend),
            EFFORT.load(Ordering::Relaxed)
        );
        reply(&mut st, 200, "application/json", body.as_bytes());
        return;
    }
    if method == "GET" && path.starts_with("/v1/models") {
        reply(&mut st, 200, "application/json", MODELS.as_bytes());
        return;
    }
    if method == "GET" && (path == "/" || path.starts_with("/?")) {
        let html = panel_html(cfg);
        reply(&mut st, 200, "text/html; charset=utf-8", html.as_bytes());
        return;
    }
    if method == "POST" && (path == "/save" || path.starts_with("/save?")) {
        match save_panel(&body) {
            Ok(()) => reply(
                &mut st,
                200,
                "text/html; charset=utf-8",
                b"<!doctype html><html lang=pt-BR><head><meta charset=utf-8><meta http-equiv=refresh content=\"1;url=/\"></head><body>Salvo. <a href=/voltar</a></body></html>",
            ),
            Err(e) => reply(
                &mut st,
                400,
                "text/html; charset=utf-8",
                format!(
                    "<!doctype html><html lang=pt-BR><body>Erro: {} <a href=/voltar</a></body></html>",
                    html_esc(&e)
                )
                .as_bytes(),
            ),
        }
        return;
    }
    if method == "POST" && path.starts_with("/v1/chat/completions") {
        let raw = String::from_utf8_lossy(&body).into_owned();
        let v = j::parse(&raw);
        let stream = v
            .as_ref()
            .ok()
            .and_then(|x| x.get("stream"))
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let model = v
            .as_ref()
            .ok()
            .and_then(|x| x.get("model"))
            .and_then(|x| x.as_str())
            .unwrap_or("clef-router")
            .to_string();
        match route(cfg, &raw) {
            Route::Pass => passthrough(&mut st, cfg, &body, stream),
            Route::Fwd(nb) => passthrough(&mut st, cfg, &nb, stream),
            Route::Synth(t) => synth(&mut st, &model, &t, stream),
        }
        return;
    }
    if path.starts_with("/v1/") {
        // repasse generico: preserva path+query e conta como passthrough
        // (antes caia em 404 e quebrava clientes que usam /responses etc.)
        let q = path.to_string();
        let base = cfg.upstream.trim_end_matches('/');
        let url = if base.ends_with("/v1") && q.starts_with("/v1/") {
            format!("{}{}", base, &q[3..])
        } else {
            format!("{}{}", base, q)
        };
        let stream = String::from_utf8_lossy(&body).contains("\"stream\":true")
            || String::from_utf8_lossy(&body).contains("\"stream\": true");
        log(&format!("unhandled {} -> passthrough {}", q, url));
        bump(&PASS);
        passthrough_to(&mut st, cfg, &url, &body, method, stream);
        return;
    }
    log(&format!("404 {} {}", method, path));
    reply(&mut st, 404, "application/json", r#"{"error":"not found"}"#.as_bytes());
}

static CFG: OnceLock<RwLock<Cfg>> = OnceLock::new();

fn cfg_live() -> Cfg {
    CFG.get()
        .expect("CFG nao inicializado")
        .read()
        .expect("lock CFG")
        .clone()
}

fn main() {
    let cfg = load_cfg();
    let listener = TcpListener::bind(cfg.listen.as_str())
        .unwrap_or_else(|e| panic!("bind {}: {}", cfg.listen, e));
    log(&format!(
        "clef-router em http://{} -> {} (cf account={})",
        cfg.listen,
        cfg.upstream,
        if cfg.cf_account.is_empty() {
            "NAO-CONECTADO".to_string()
        } else {
            cfg.cf_account.clone()
        }
    ));
    CFG.set(RwLock::new(cfg)).ok();
    for inc in listener.incoming() {
        if let Ok(st) = inc {
            thread::spawn(move || handle(st));
        }
    }
}
