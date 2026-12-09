"""Robo autonomo para conferencia de ponto no WebPonto (Norber NewWeb).

Executa em nuvem (ex.: GitHub Actions), faz login com credenciais de ambiente,
extrai as marcacoes do dia em Lancamentos > Justificativas, classifica os
colaboradores e gera o arquivo criptografado AES-256-CBC + HMAC-SHA256
compativel com docs/index.html.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from playwright.sync_api import sync_playwright

BRT = timezone(timedelta(hours=-3))
HORARIO_RE = re.compile(r"Horário:\s*(\d{2}:\d{2})\s+às\s+(\d{2}:\d{2})")
BASE_URL = "https://newponto.positivosmais.com/webponto/"
JUST_URL = "https://newponto.positivosmais.com/webponto/just_user/justuser.asp"


def parse_hhmm(hhmm: str) -> int | None:
    try:
        h, m = map(int, hhmm.split(":"))
        return h * 60 + m
    except Exception:
        return None


def extrair_turno(header: str) -> tuple[str, str]:
    m = HORARIO_RE.search(header)
    if m:
        return m.group(1), m.group(2)
    if "Folga" in header:
        return "Folga", ""
    if "Feriado" in header:
        return "Feriado", ""
    return "Outro", ""


def classificar(days: list[dict], data_alvo: str, hora_ref: str) -> dict[str, str]:
    dia = next((d for d in days if d.get("header", "").startswith(data_alvo)), None)
    if not dia:
        return {
            "turno": "Sem escala/Folga",
            "marc1": "",
            "marc2": "",
            "irregularidade": "",
            "justificativa": "",
            "status": "SEM_ESCALA",
        }

    header = dia.get("header", "")
    inicio, fim = extrair_turno(header)
    turno_str = f"{inicio} as {fim}" if fim else inicio
    m1 = (dia.get("m1") or "").strip()
    m2 = (dia.get("m2") or "").strip()
    irr = (dia.get("irr") or "").strip()
    just = (dia.get("just") or "").strip()

    min_ref = parse_hhmm(hora_ref)
    min_ini = parse_hhmm(inicio)

    if m1:
        status = "ATRASO" if "Atraso" in irr else "OK"
    elif min_ini is not None and min_ref is not None and min_ini > min_ref:
        status = "TURNO_FUTURO"
    elif just and just != "Débito Bco Horas":
        status = "JUSTIFICADO"
    elif inicio in ("Folga", "Feriado"):
        status = "FOLGA_FERIADO"
    else:
        status = "PENDENTE"

    return {
        "turno": turno_str,
        "marc1": m1,
        "marc2": m2,
        "irregularidade": irr,
        "justificativa": just,
        "status": status,
    }


def coletar_webponto(user: str, password: str, data_alvo: str) -> list[dict]:
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context()
        page = context.new_page()
        resp = page.goto(BASE_URL, wait_until="domcontentloaded", timeout=60000)
        print(f"Login page status={resp.status if resp else None} url={page.url} title={page.title()!r}")

        page.locator('input[name="requiredusuario"]').fill(user)
        page.locator('input[type="password"]').fill(password)
        page.locator('input[type="submit"], input[value*="OK"]').first.click()
        page.wait_for_url("**/menu/main.asp*", timeout=30000)

        page.goto(JUST_URL, wait_until="domcontentloaded", timeout=60000)
        page.wait_for_timeout(1500)

        extrato = page.evaluate(
            """async (today) => {
                const top = window.frames[0];
                const sel = top.document.querySelector('select[name="lstNome"]');
                const mainFrameEl = document.querySelector('frame[name="mainFrame"]');
                const results = [];

                function waitMainLoad() {
                    return new Promise((resolve) => {
                        let done = false;
                        const finish = () => { if (!done) { done = true; resolve(); } };
                        const onLoad = () => { mainFrameEl.removeEventListener('load', onLoad); setTimeout(finish, 150); };
                        mainFrameEl.addEventListener('load', onLoad);
                        setTimeout(finish, 4000);
                    });
                }

                for (let i = 1; i < sel.options.length; i++) {
                    const p = waitMainLoad();
                    sel.selectedIndex = i;
                    if (typeof sel.onchange === 'function') sel.onchange();
                    else sel.dispatchEvent(new top.Event('change', { bubbles: true }));
                    await p;

                    const main = window.frames[1];
                    const trs = Array.from(main.document.querySelectorAll('table tr'));
                    const days = [];
                    for (let r = 0; r < trs.length; r++) {
                        const txt = trs[r].innerText.replace(/\\s+/g, ' ').trim();
                        if (txt.startsWith(today)) {
                            const nextTr = trs[r + 1];
                            const m1 = nextTr?.querySelector('input[name^="Marc1"]')?.value?.trim() || '';
                            const m2 = nextTr?.querySelector('input[name^="Marc2"]')?.value?.trim() || '';
                            const irr = nextTr?.querySelector('input[name^="Irre"]')?.value?.trim() || '';
                            const justSel = nextTr?.querySelector('select[name^="lstNome"]');
                            const just = justSel ? justSel.options[justSel.selectedIndex]?.text?.trim() || '' : '';
                            days.push({ header: txt, m1, m2, irr, just });
                        }
                    }
                    results.push({ nome: sel.options[i].text.trim(), codigo: sel.options[i].value, days });
                }
                return results;
            }""",
            data_alvo,
        )
        browser.close()
        return extrato


def criptografar_json(payload_json: str, dash_user: str, dash_pass: str) -> str:
    salt = os.urandom(16)
    iv = os.urandom(16)
    iterations = 100000
    cred = f"{dash_user}:{dash_pass}".encode("utf-8")
    derived = hashlib.pbkdf2_hmac("sha256", cred, salt, iterations, dklen=64)
    aes_key, hmac_key = derived[:32], derived[32:]

    padder = padding.PKCS7(128).padder()
    padded = padder.update(payload_json.encode("utf-8")) + padder.finalize()
    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()

    mac = hmac.new(hmac_key, iv + ct, hashlib.sha256).digest()
    return json.dumps(
        {
            "v": 1,
            "iter": iterations,
            "salt": base64.b64encode(salt).decode("ascii"),
            "iv": base64.b64encode(iv).decode("ascii"),
            "hmac": base64.b64encode(mac).decode("ascii"),
            "ct": base64.b64encode(ct).decode("ascii"),
        },
        separators=(",", ":"),
    )


def main() -> None:
    wp_user = os.environ["WEBPONTO_USER"]
    wp_pass = os.environ["WEBPONTO_PASS"]
    dash_user = os.environ["DASHBOARD_USER"]
    dash_pass = os.environ["DASHBOARD_PASS"]

    agora = datetime.now(BRT)
    data_alvo = agora.strftime("%d/%m/%Y")
    hora_ref = agora.strftime("%H:%M")

    extrato = coletar_webponto(wp_user, wp_pass, data_alvo)
    linhas = []
    contagem: dict[str, int] = {}
    for colab in extrato:
        info = classificar(colab.get("days", []), data_alvo, hora_ref)
        st = info["status"]
        contagem[st] = contagem.get(st, 0) + 1
        linhas.append({"nome": colab.get("nome", ""), "codigo": colab.get("codigo", ""), **info})

    ordem = {"PENDENTE": 0, "ATRASO": 1, "JUSTIFICADO": 2, "OK": 3, "TURNO_FUTURO": 4, "FOLGA_FERIADO": 5, "SEM_ESCALA": 6}
    linhas.sort(key=lambda x: (ordem.get(x["status"], 9), x["nome"]))

    resumo_json = json.dumps(
        {"data": data_alvo, "hora": hora_ref, "total": len(linhas), "contagem": contagem, "linhas": linhas},
        ensure_ascii=False,
    )
    enc_json = criptografar_json(resumo_json, dash_user, dash_pass)
    out_file = Path("docs/dados_ponto.enc.json")
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(enc_json, encoding="utf-8")
    print(f"Atualizado {data_alvo} {hora_ref} | Total: {len(linhas)} | Contagem: {contagem}")


if __name__ == "__main__":
    main()
