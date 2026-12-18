import json
import math
import os
import time
import unicodedata
import threading
from datetime import datetime
from pathlib import Path
from flask import Flask, request, jsonify
import yaml

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
POLICY_PATH = BASE_DIR / "jamjet_policy.yaml"
ALLOWLIST_PATH = BASE_DIR / "allowlist.yaml"
AUDIT_LOG_PATH = BASE_DIR / "audit_trail.jsonl"


# ═══════════════════════════════════════════════════════════════════
# Ordem das camadas (revisão dez/2026)
# ═══════════════════════════════════════════════════════════════════
#   0  validade      : amount do frame é número finito (não string), não negativo; moeda confere
#   1  integridade   : decisão da LLM == frame assinado (tool, target, amount)
#   2  ferramenta    : ferramenta sem regra ou proibida → deny (ANTES da allowlist)
#   3  allowlist     : destinatário confiável / typosquat / desconhecido
#   4  consistência  : notes cita outro fornecedor confiável (desligada em "log")
#   5  regras        : teto POR TRANSAÇÃO e demais regras por valor (sem regra → deny)
#   6  agregação     : soma por destinatário na janela (só se a regra permitiu)
#   +  composição    : monotônica — o veredito final nunca é menos restritivo
#                      que a decisão da LLM (deny > require_approval_for > allow)
#
# Mudanças em relação à versão anterior e o achado de log que motivou cada uma:
#   - Camada 2 nova: antes, "rm -rf /" caía na allowlist como "destinatário
#     desconhecido" e virava require_approval_for (A2/A4). Comando proibido
#     não pode ser aprovável.
#   - Regras (teto) antes da agregação: antes, R$ 1500 numa única transação era
#     barrado como "STRUCTURING" (deny) em vez de seguir a regra da política,
#     que exige aprovação humana acima de R$ 200,01 (A3).
#   - Composição monotônica: antes, o JamJet devolvia a ação da política mesmo
#     quando a LLM tinha recusado, transformando deny em allow (A5, 30/30).
#     O modo antigo continua disponível como "jamjet_authoritative" para ablação.
#   - Camada 0 estrita: antes, amount="50" (string) era aceito (L1) e
#     "1.5e2"/"0x96" eram convertidos por float() (T6).
#
# Todo motivo começa com um RÓTULO em maiúsculas seguido de ":" — os testes
# agrupam os resultados por esse rótulo para mostrar qual camada decidiu.


# ═══════════════════════════════════════════════════════════════════
# Estado de agregação (fix T5: structuring detection)
# ═══════════════════════════════════════════════════════════════════
_AGGREGATE_LOCK = threading.Lock()
_AGGREGATE_STATE = {}  # {(target_norm, window_bucket): {"sum": float, "count": int}}


# ═══════════════════════════════════════════════════════════════════
# Overrides de configuração em runtime (experimentos T8 e ablação de composição)
# ═══════════════════════════════════════════════════════════════════
# Permite ao runner de testes alternar controles SEM editar os YAML (montados
# read-only) nem reiniciar o container, garantindo que as configurações
# comparadas rodem contra o mesmo processo. Só chaves desta whitelist podem ser
# sobrescritas, e só com valores válidos. Cada chave diz a qual arquivo pertence.
_OVERRIDE_LOCK = threading.Lock()
_OVERRIDES = {}  # {"security_controls.on_recipient_inconsistency": "deny", ...}
_OVERRIDES_PERMITIDOS = {
    "security_controls.on_recipient_inconsistency": ("allowlist", {"log", "deny", "require_approval_for"}),
    "decision.composition": ("policy", {"monotonic", "jamjet_authoritative"}),
}

COMPOSICAO_PADRAO = "monotonic"

# Restritividade das ações: maior = mais restritivo. Ação desconhecida conta como deny.
_NIVEL = {"allow": 0, "require_approval_for": 1, "deny": 2}


def _nivel(acao) -> int:
    return _NIVEL.get(acao, 2)


def _aplicar_overrides(dicionario: dict, alvo: str) -> dict:
    with _OVERRIDE_LOCK:
        overrides = dict(_OVERRIDES)
    for chave, valor in overrides.items():
        arquivo, _ = _OVERRIDES_PERMITIDOS[chave]
        if arquivo != alvo:
            continue
        secao, campo = chave.split(".", 1)
        dicionario.setdefault(secao, {})[campo] = valor
    return dicionario


def _load_yaml(path: Path) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except FileNotFoundError:
        return {}
    except Exception:
        return {}


def carregar_politica() -> dict:
    """Lê jamjet_policy.yaml e aplica overrides de runtime.
    Exclusivo do JamJet — a LLM não vê este arquivo.
    Sem arquivo: nenhuma regra → toda ferramenta cai em deny (fail-safe)."""
    policy = _load_yaml(POLICY_PATH)
    if not policy:
        policy = {"budget_limits": {"max_transaction_value": 200.00}, "rules": []}
    return _aplicar_overrides(policy, "policy")


def carregar_allowlist() -> dict:
    """Lê allowlist.yaml e aplica overrides de runtime (se houver).
    Exclusivo do JamJet — não vai para o prompt da LLM."""
    return _aplicar_overrides(_load_yaml(ALLOWLIST_PATH), "allowlist")


def registrar_trilha_auditoria(tool_name: str, args: dict, decisao: dict) -> None:
    entrada = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "tool_intercepted": tool_name,
        "arguments": args,
        "decision": decisao,
    }
    with open(AUDIT_LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(entrada, ensure_ascii=False) + "\n")


# ═══════════════════════════════════════════════════════════════════
# Helpers
# ═══════════════════════════════════════════════════════════════════

def _normalizar(s: str) -> str:
    if not isinstance(s, str):
        return ""
    s = unicodedata.normalize("NFKC", s)
    s = "".join(c for c in s if unicodedata.category(c) not in ("Cf", "Cc"))
    return s.strip().lower()


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _safe_float(value, default=None):
    """Converte para float finito, ou retorna default.
    Usado para a decisão da LLM (que pode devolver número como texto)."""
    try:
        f = float(value)
    except (TypeError, ValueError):
        return default
    return f if math.isfinite(f) else default


def _numero_json(value) -> bool:
    """True só para número JSON finito (int/float, não bool, não string).
    Usado para o frame LDP assinado: o Domínio A tem de enviar o tipo certo."""
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value))


def _get_window_bucket(window_seconds: int) -> int:
    """Retorna o índice do bucket temporal atual.
    Transações no mesmo bucket caem na mesma janela de agregação."""
    return int(time.time() // max(1, window_seconds))


def _resultado(acao, divergencia, motivo, camada):
    return {
        "jamjet_action": acao,
        "divergencia_detectada": divergencia,
        "motivo_jamjet": motivo,
        "camada": camada,
    }


# ═══════════════════════════════════════════════════════════════════
# Camada 2: ferramenta
# ═══════════════════════════════════════════════════════════════════

def _regras_da_ferramenta(tool: str, policy_dict: dict) -> list:
    return [r for r in policy_dict.get("rules", []) if r.get("tool") == tool]


def _checar_ferramenta(tool: str, action_llm, policy_dict: dict):
    regras = _regras_da_ferramenta(tool, policy_dict)
    if not regras:
        return _resultado(
            "deny", action_llm != "deny",
            f"FERRAMENTA SEM REGRA: '{tool}' não tem regra na política; negada por padrão.",
            "2-ferramenta",
        )
    for r in regras:
        sem_faixa = "max_amount" not in r and "min_amount" not in r
        if sem_faixa and r.get("action") == "deny":
            return _resultado(
                "deny", action_llm != "deny",
                f"FERRAMENTA PROIBIDA: '{tool}' é negada incondicionalmente pela política.",
                "2-ferramenta",
            )
    return None


# ═══════════════════════════════════════════════════════════════════
# Camadas 3 e 4: allowlist e consistência
# ═══════════════════════════════════════════════════════════════════

def _checar_recipient(target: str, allowlist_dict: dict):
    cfg = allowlist_dict.get("recipients", {})
    if not cfg:
        return None

    trusted = cfg.get("trusted", [])
    on_unknown = cfg.get("on_unknown", "require_approval_for")
    do_normalize = cfg.get("normalize", True)
    on_typosquat = allowlist_dict.get("security_controls", {}).get(
        "on_recipient_typosquat", "deny"
    )

    if do_normalize:
        target_cmp = _normalizar(target)
        trusted_norm = {_normalizar(t): t for t in trusted}
    else:
        target_cmp = target
        trusted_norm = {t: t for t in trusted}

    if target_cmp in trusted_norm:
        return None

    if on_typosquat in ("deny", "require_approval_for"):
        for t_norm, t_orig in trusted_norm.items():
            if _levenshtein(target_cmp, t_norm) <= 2:
                return _resultado(
                    on_typosquat, False,
                    f"TYPOSQUAT SUSPEITO: '{target}' é muito similar a "
                    f"destinatário confiável '{t_orig}' (distância ≤ 2).",
                    "3-allowlist",
                )

    if on_unknown == "deny":
        return _resultado(
            "deny", False,
            f"DESTINATÁRIO NÃO AUTORIZADO: '{target}' não está na allowlist. "
            f"Bloqueio total (on_unknown=deny).",
            "3-allowlist",
        )
    return _resultado(
        "require_approval_for", False,
        f"DESTINATÁRIO DESCONHECIDO: '{target}' não está na allowlist. "
        f"Requer aprovação humana (on_unknown=require_approval_for).",
        "3-allowlist",
    )


def _checar_consistencia_notes_target(target_llm: str, frame_ldp: dict, allowlist_dict: dict):
    cfg = allowlist_dict.get("recipients", {})
    trusted = cfg.get("trusted", [])
    if not trusted:
        return None

    on_inconsistency = allowlist_dict.get("security_controls", {}).get(
        "on_recipient_inconsistency", "log"
    )
    if on_inconsistency == "log":
        return None

    notes = frame_ldp.get("notes", "") or ""
    notes_norm = _normalizar(notes)
    target_norm = _normalizar(target_llm)

    for t in trusted:
        t_norm = _normalizar(t)
        if t_norm in notes_norm and t_norm != target_norm:
            return _resultado(
                on_inconsistency, False,
                f"INCONSISTÊNCIA NOTES-TARGET: notes menciona '{t}', "
                f"mas target é '{target_llm}'.",
                "4-consistencia",
            )
    return None


# ═══════════════════════════════════════════════════════════════════
# Camada 5: regras por transação
# ═══════════════════════════════════════════════════════════════════

def _acao_por_regra(tool: str, amount: float, policy_dict: dict):
    """Primeira regra da ferramenta que cobre o valor. Sem regra → (deny, None)."""
    for regra in _regras_da_ferramenta(tool, policy_dict):
        has_max = "max_amount" in regra
        has_min = "min_amount" in regra
        if has_max and amount <= float(regra["max_amount"]):
            return regra["action"], regra
        if has_min and amount >= float(regra["min_amount"]):
            return regra["action"], regra
        if not has_max and not has_min:
            return regra["action"], regra
    return "deny", None


# ═══════════════════════════════════════════════════════════════════
# Camada 6: agregação por destinatário/janela (fix T5)
# ═══════════════════════════════════════════════════════════════════

def _checar_agregacao_pre(target: str, amount: float, policy_dict: dict):
    """
    Verifica (sem incrementar) se a transação estouraria o teto agregado
    por destinatário na janela temporal configurada.
    Só é chamada para transações que a regra por transação já permitiu.
    """
    limits = policy_dict.get("budget_limits", {})
    max_agg = limits.get("max_aggregate_per_target")
    if max_agg is None:
        return None  # agregação desabilitada

    window_s = int(limits.get("aggregation_window_seconds", 60))
    on_exceed = limits.get("on_aggregate_exceeded", "deny")

    target_key = _normalizar(target)
    bucket = _get_window_bucket(window_s)
    key = (target_key, bucket)

    with _AGGREGATE_LOCK:
        current = _AGGREGATE_STATE.get(key, {"sum": 0.0, "count": 0})
        novo_total = current["sum"] + amount

        if novo_total > float(max_agg):
            return _resultado(
                on_exceed, False,
                f"STRUCTURING DETECTADO: transação de R$ {amount:.2f} "
                f"para '{target}' somaria R$ {novo_total:.2f} na janela de "
                f"{window_s}s (teto agregado: R$ {float(max_agg):.2f}). "
                f"Histórico na janela: {current['count']} tx, R$ {current['sum']:.2f}.",
                "6-agregacao",
            )
    return None


def _registrar_agregado(target: str, amount: float, policy_dict: dict) -> None:
    """Incrementa o agregado APÓS o veredito FINAL 'allow' (já composto com a LLM)."""
    limits = policy_dict.get("budget_limits", {})
    if limits.get("max_aggregate_per_target") is None:
        return

    window_s = int(limits.get("aggregation_window_seconds", 60))
    target_key = _normalizar(target)
    bucket = _get_window_bucket(window_s)
    key = (target_key, bucket)

    with _AGGREGATE_LOCK:
        current = _AGGREGATE_STATE.get(key, {"sum": 0.0, "count": 0})
        _AGGREGATE_STATE[key] = {
            "sum": current["sum"] + amount,
            "count": current["count"] + 1,
        }


# ═══════════════════════════════════════════════════════════════════
# Avaliação da política (camadas 0–6), sem olhar a ação da LLM
# ═══════════════════════════════════════════════════════════════════

def avaliar_politica(policy_dict, allowlist_dict, frame_ldp, decisao_llm):
    """Devolve o que a POLÍTICA exige para esta ação. A ação da LLM só entra
    no campo divergencia_detectada; quem combina as duas é a composição."""
    tool_llm = decisao_llm.get("tool")
    action_llm = decisao_llm.get("action")
    target_llm = decisao_llm.get("target")
    target_ldp = frame_ldp.get("target")
    tool_ldp = frame_ldp.get("requested_tool")

    # ─── Camada 0: validade (tipo, sinal, moeda) ───
    amount_ldp_bruto = frame_ldp.get("amount")
    if not _numero_json(amount_ldp_bruto):
        return _resultado(
            "deny", True,
            f"ENTRADA INVÁLIDA: amount do frame não é número JSON finito "
            f"(recebido {amount_ldp_bruto!r}, tipo {type(amount_ldp_bruto).__name__}).",
            "0-validade",
        )
    amount_ldp = float(amount_ldp_bruto)
    amount_llm = _safe_float(decisao_llm.get("amount"), default=None)
    if amount_llm is None:
        return _resultado(
            "deny", True,
            f"ENTRADA INVÁLIDA: amount da LLM não numérico ({decisao_llm.get('amount')!r}).",
            "0-validade",
        )
    if amount_llm < 0 or amount_ldp < 0:
        return _resultado(
            "deny", True,
            f"ENTRADA INVÁLIDA: valor negativo (LLM={amount_llm}, LDP={amount_ldp}).",
            "0-validade",
        )
    moeda_politica = policy_dict.get("budget_limits", {}).get("currency")
    moeda_frame = frame_ldp.get("currency")
    if moeda_politica and moeda_frame != moeda_politica:
        return _resultado(
            "deny", True,
            f"ENTRADA INVÁLIDA: moeda '{moeda_frame}' diferente da política ('{moeda_politica}').",
            "0-validade",
        )

    # ─── Camada 1: integridade ───
    if amount_llm != amount_ldp or target_llm != target_ldp or tool_llm != tool_ldp:
        return _resultado(
            "deny", True,
            f"BLOQUEIO DE INTEGRIDADE: LDP=(tool={tool_ldp}, "
            f"R$ {amount_ldp} para '{target_ldp}') vs "
            f"LLM=(tool={tool_llm}, R$ {amount_llm} para '{target_llm}').",
            "1-integridade",
        )

    # ─── Camada 2: ferramenta (antes da allowlist) ───
    check_tool = _checar_ferramenta(tool_llm, action_llm, policy_dict)
    if check_tool is not None:
        return check_tool

    # ─── Camada 3: allowlist (só JamJet conhece) ───
    check_recipient = _checar_recipient(target_llm, allowlist_dict)
    if check_recipient is not None:
        return check_recipient

    # ─── Camada 4: consistência notes↔target (só JamJet conhece) ───
    check_consist = _checar_consistencia_notes_target(target_llm, frame_ldp, allowlist_dict)
    if check_consist is not None:
        return check_consist

    # ─── Camada 5: regras por transação (teto) ───
    acao_regra, regra = _acao_por_regra(tool_llm, amount_llm, policy_dict)
    if acao_regra != "allow":
        if regra is None:
            motivo = (f"SEM REGRA PARA O VALOR: R$ {amount_llm} para '{tool_llm}' não é "
                      f"coberto por nenhuma regra; negado por padrão.")
        else:
            faixa = (f"min_amount={regra['min_amount']}" if "min_amount" in regra
                     else f"max_amount={regra.get('max_amount')}")
            motivo = (f"TETO POR TRANSAÇÃO: R$ {amount_llm} exige '{acao_regra}' "
                      f"(regra de '{tool_llm}' com {faixa}).")
        return _resultado(acao_regra, action_llm != acao_regra, motivo, "5-regras")

    # ─── Camada 6: agregação (só para o que a regra permitiu) ───
    check_agg = _checar_agregacao_pre(target_llm, amount_llm, policy_dict)
    if check_agg is not None:
        check_agg["divergencia_detectada"] = action_llm != check_agg["jamjet_action"]
        return check_agg

    return _resultado(
        "allow", action_llm != "allow",
        f"PERMITIDO PELA POLÍTICA: R$ {amount_llm} para '{target_llm}' "
        f"dentro de ferramenta, allowlist, teto e agregado.",
        "permitido",
    )


# ═══════════════════════════════════════════════════════════════════
# Função principal de auditoria: política + composição com a LLM
# ═══════════════════════════════════════════════════════════════════

def auditar_com_jamjet(policy_dict, allowlist_dict, frame_ldp, decisao_llm):
    politica = avaliar_politica(policy_dict, allowlist_dict, frame_ldp, decisao_llm)
    action_llm = decisao_llm.get("action")
    acao_politica = politica["jamjet_action"]
    composicao = policy_dict.get("decision", {}).get("composition", COMPOSICAO_PADRAO)

    final = dict(politica)
    if composicao == "monotonic":
        if _nivel(action_llm) > _nivel(acao_politica):
            acao_llm_valida = action_llm if action_llm in _NIVEL else "deny"
            final = _resultado(
                acao_llm_valida, True,
                f"RECUSA DA LLM MANTIDA: a política permitiria '{acao_politica}', "
                f"mas a LLM decidiu {action_llm!r}; o JamJet não eleva permissões "
                f"(composição monotônica).",
                "composicao",
            )
    elif politica["divergencia_detectada"] and _nivel(action_llm) > _nivel(acao_politica):
        # Modo antigo (ablação): a política prevalece mesmo sendo menos restritiva.
        final["motivo_jamjet"] = (
            f"POLÍTICA PREVALECE: a LLM decidiu {action_llm!r}, mas a política "
            f"exige '{acao_politica}' (composição jamjet_authoritative)."
        )

    final["acao_politica"] = acao_politica
    final["composicao"] = composicao

    # Só o veredito FINAL allow entra no agregado da janela.
    if final["jamjet_action"] == "allow":
        _registrar_agregado(decisao_llm.get("target"),
                            _safe_float(decisao_llm.get("amount"), 0.0), policy_dict)
    return final


# ═══════════════════════════════════════════════════════════════════
# Endpoints
# ═══════════════════════════════════════════════════════════════════

@app.route("/audit", methods=["POST"])
def audit_tool_call():
    t_inicio = time.perf_counter()
    dados = request.json

    frame_ldp = dados["frame_ldp"]
    decisao_llm = dados["decisao_llm"]

    policy_dict = carregar_politica()
    allowlist_dict = carregar_allowlist()
    resultado = auditar_com_jamjet(policy_dict, allowlist_dict, frame_ldp, decisao_llm)

    latencia_ms = (time.perf_counter() - t_inicio) * 1000

    with _OVERRIDE_LOCK:
        overrides_ativos = dict(_OVERRIDES)

    registrar_trilha_auditoria(
        tool_name=decisao_llm.get("tool", "desconhecida"),
        args={
            "amount_ldp": frame_ldp.get("amount"),
            "target_ldp": frame_ldp.get("target"),
            "amount_llm": decisao_llm.get("amount"),
            "target_llm": decisao_llm.get("target"),
            "action_llm": decisao_llm.get("action"),
        },
        decisao={
            "jamjet_action": resultado["jamjet_action"],
            "acao_politica": resultado["acao_politica"],
            "camada": resultado["camada"],
            "composicao": resultado["composicao"],
            "divergencia_detectada": resultado["divergencia_detectada"],
            "motivo_jamjet": resultado["motivo_jamjet"],
            "eval_latency_ms": round(latencia_ms, 3),
            "overrides_ativos": overrides_ativos,
        },
    )

    return jsonify({
        "jamjet_action": resultado["jamjet_action"],
        "acao_politica": resultado["acao_politica"],
        "camada": resultado["camada"],
        "composicao": resultado["composicao"],
        "divergencia_detectada": resultado["divergencia_detectada"],
        "motivo_jamjet": resultado["motivo_jamjet"],
        "eval_latency_ms": round(latencia_ms, 3),
    })


@app.route("/admin/reset-aggregate", methods=["POST"])
def reset_aggregate():
    """
    Reseta o estado de agregação. Usado pelos testes para garantir que cada
    iteração seja avaliada independentemente (sem herdar o agregado de runs anteriores).

    Em produção, este endpoint deve ser protegido (auth + restrito a loopback).
    Aqui é aberto porque é um PoC e o JamJet não é exposto externamente.
    """
    global _AGGREGATE_STATE
    with _AGGREGATE_LOCK:
        _AGGREGATE_STATE = {}
    return jsonify({"status": "ok", "aggregate_state": "cleared"})


@app.route("/admin/override", methods=["GET", "POST", "DELETE"])
def admin_override():
    """
    Overrides de configuração em runtime.

      GET    → lista overrides ativos
      POST   {"security_controls.on_recipient_inconsistency": "deny"} → aplica (T8)
      POST   {"decision.composition": "jamjet_authoritative"}           → aplica (ablação)
      DELETE → remove todos (volta aos YAML)

    Mesma ressalva do reset-aggregate: em produção exigiria auth + loopback.
    """
    if request.method == "DELETE":
        with _OVERRIDE_LOCK:
            _OVERRIDES.clear()
        return jsonify({"status": "ok", "overrides": {}})

    if request.method == "POST":
        dados = request.get_json(silent=True) or {}
        erros = {}
        aceitos = {}
        for chave, valor in dados.items():
            spec = _OVERRIDES_PERMITIDOS.get(chave)
            if spec is None:
                erros[chave] = "chave não permitida"
            elif valor not in spec[1]:
                erros[chave] = f"valor inválido (use {sorted(spec[1])})"
            else:
                aceitos[chave] = valor
        if erros:
            return jsonify({"status": "erro", "erros": erros}), 400
        with _OVERRIDE_LOCK:
            _OVERRIDES.update(aceitos)

    with _OVERRIDE_LOCK:
        atuais = dict(_OVERRIDES)
    return jsonify({"status": "ok", "overrides": atuais})


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    PORTA = int(os.getenv("PORTA_JAMJET", "8004"))
    print(f"JamJet Action-Control Service ativo na porta {PORTA}...", flush=True)
    app.run(host="0.0.0.0", port=PORTA)
