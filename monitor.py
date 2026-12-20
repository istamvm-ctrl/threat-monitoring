#!/usr/bin/env python3
"""
Мониторинг угроз - базовое задание
Собирает данные из Suricata, VirusTotal и Vulners, анализирует и реагирует
"""

import json
import os
import re
from datetime import datetime
from pathlib import Path

import pandas as pd
import requests
import matplotlib
matplotlib.use("Agg")  # чтобы не открывал окно
import matplotlib.pyplot as plt

# настройки
LOG_FILE = Path("data/suricata_eve.json")
VT_DEMO_FILE = Path("data/virustotal_demo.json")
VULNERS_DEMO_FILE = Path("data/vulners_demo.json")
OUTPUT_DIR = Path("output")

VT_API_KEY = os.getenv("VT_API_KEY", "")
VULNERS_API_KEY = os.getenv("VULNERS_API_KEY", "")
TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")

# пороги
CVSS_THRESHOLD = 7.0
VT_MALICIOUS_THRESHOLD = 3
DNS_THRESHOLD = 10
TOP_N = 5
TIMEOUT = 10

LOCAL_PREFIXES = ("10.", "192.168.", "172.16.", "127.")
CVE_RE = r"CVE-\d{4}-\d{4,7}"


def load_json(path):
    """читаем json файл"""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[!] не удалось прочитать {path}: {exc}")
        return {}


VT_DEMO = {}
VULNERS_DEMO = {}
try:
    VT_DEMO = load_json(VT_DEMO_FILE)
    VULNERS_DEMO = load_json(VULNERS_DEMO_FILE)
except (OSError, json.JSONDecodeError):
    pass


def load_suricata_events(path):
    """загружаем события из лога Suricata"""
    events = []
    if not Path(path).exists():
        print(f"[!] файл логов не найден: {path}")
        return events

    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError:
            print(f"[!] пропущена битая строка {number}")
            continue

        alert = raw.get("alert") or {}
        dns = raw.get("dns") or {}
        events.append({
            "timestamp": raw.get("timestamp", ""),
            "event_type": raw.get("event_type", ""),
            "src_ip": raw.get("src_ip", ""),
            "dest_ip": raw.get("dest_ip", ""),
            "signature": alert.get("signature") or "",
            "severity": alert.get("severity"),
            "domain": dns.get("rrname") or "",
        })

    print(f"[+] Suricata: загружено {len(events)} событий")
    return events


def check_ip_virustotal(ip):
    """проверяем репутацию IP через VirusTotal"""
    payload = None
    source = "demo"

    if VT_API_KEY:
        try:
            resp = requests.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": VT_API_KEY}, timeout=TIMEOUT)
            if resp.status_code == 200:
                payload = resp.json()
                source = "api"
            else:
                print(f"[!] VirusTotal код {resp.status_code} для {ip} - использую демо")
        except requests.RequestException as exc:
            print(f"[!] VirusTotal недоступен ({exc})")

    if payload is None:
        payload = VT_DEMO.get(ip, {})

    attrs = ((payload.get("data") or {}).get("attributes") or {})
    stats = attrs.get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    total = malicious + suspicious + int(stats.get("harmless", 0)) + int(stats.get("undetected", 0))

    return {
        "ip": ip,
        "malicious": malicious,
        "suspicious": suspicious,
        "total_engines": total,
        "country": attrs.get("country", ""),
        "source": source if stats else "нет данных",
    }


def check_cve_vulners(cve_id):
    """ищем CVSS для CVE через Vulners"""
    payload = None
    source = "demo"

    if VULNERS_API_KEY:
        try:
            resp = requests.post(
                "https://vulners.com/api/v3/search/lucene/",
                json={"query": cve_id, "size": 5},
                headers={"X-Api-Key": VULNERS_API_KEY}, timeout=TIMEOUT)
            if resp.status_code == 200:
                payload = resp.json()
                source = "api"
            else:
                print(f"[!] Vulners код {resp.status_code} для {cve_id}")
        except requests.RequestException as exc:
            print(f"[!] Vulners недоступен ({exc})")

    if payload is None:
        payload = VULNERS_DEMO.get(cve_id, {})

    result = {"id": cve_id, "cvss": 0.0, "title": "", "source": source}

    for item in ((payload.get("data") or {}).get("search") or []):
        src = item.get("_source") or item
        cvss = src.get("cvss") or {}
        try:
            score = float(cvss.get("score", 0) if isinstance(cvss, dict) else cvss)
        except (TypeError, ValueError):
            score = 0.0

        if score > result["cvss"]:
            result["cvss"] = round(score, 1)
            result["title"] = src.get("title", "")

    return result


def is_local(ip):
    """проверяем, локальный ли адрес"""
    return isinstance(ip, str) and ip.startswith(LOCAL_PREFIXES)


def pick_external_ip(row):
    """находим внешний IP в событии"""
    src, dst = row["src_ip"], row["dest_ip"]
    if is_local(src) and dst and not is_local(dst):
        return dst
    if is_local(dst) and src and not is_local(src):
        return src
    return ""


def analyze_logs(events):
    """анализируем логи: считаем события по IP, DNS, CVE"""
    cols = ["external_ip", "events", "alerts", "dns_queries", "signatures"]
    frame = pd.DataFrame(events, columns=["timestamp", "event_type", "src_ip", "dest_ip",
                                          "signature", "severity", "domain"])
    if frame.empty:
        return pd.DataFrame(columns=cols), {}, []

    # добавляем колонку с внешним IP
    frame["external_ip"] = frame.apply(pick_external_ip, axis=1)
    external = frame[frame["external_ip"] != ""]

    if external.empty:
        return pd.DataFrame(columns=cols), {}, []

    # группируем по внешнему IP
    stats = external.groupby("external_ip").agg(
        events=("event_type", "size"),
        alerts=("event_type", lambda x: int((x == "alert").sum())),
        dns_queries=("event_type", lambda x: int((x == "dns").sum())),
    ).reset_index()

    # собираем сигнатуры
    sigs = {}
    for ip, group in external[external["signature"] != ""].groupby("external_ip"):
        sigs[ip] = sorted(set(group["signature"]))
    stats["signatures"] = stats["external_ip"].map(lambda ip: sigs.get(ip, []))
    stats = stats.sort_values("events", ascending=False).reset_index(drop=True)

    # DNS запросы
    dns = frame[(frame["event_type"] == "dns") & (frame["domain"] != "")]
    dns_counts = dns.groupby(["src_ip", "domain"]).size().to_dict()

    # CVE из сигнатур
    cve_ids = sorted({cve for sig in frame["signature"] for cve in re.findall(CVE_RE, sig)})

    print(f"[+] анализ: внешних IP={len(stats)}, DNS групп={len(dns_counts)}, CVE={len(cve_ids)}")
    return stats, dns_counts, cve_ids


def detect_threats(stats, vt_results, dns_counts, cve_results):
    """находим угрозы по правилам"""
    threats = []

    # подозрительные IP
    for row in stats.itertuples(index=False):
        verdict = vt_results.get(row.external_ip, {})
        cve_ids = [cve for sig in row.signatures for cve in re.findall(CVE_RE, sig)]
        max_cvss = max((cve_results.get(c, {}).get("cvss", 0) for c in cve_ids), default=0)
        dangerous = [c for c in cve_ids if cve_results.get(c, {}).get("cvss", 0) >= CVSS_THRESHOLD]

        reasons = []
        if verdict.get("malicious", 0) >= VT_MALICIOUS_THRESHOLD:
            reasons.append(f"VirusTotal: {verdict['malicious']}/{verdict['total_engines']} вредоносных")
        if row.alerts:
            reasons.append(f"Suricata алертов: {row.alerts}; " + "; ".join(row.signatures[:2]))
        if dangerous:
            reasons.append(f"уязвимости CVSS>={CVSS_THRESHOLD}: " + ", ".join(dangerous))

        if reasons:
            threats.append({
                "type": "suspicious_ip",
                "object": row.external_ip,
                "host": "",
                "events": int(row.events),
                "alerts": int(row.alerts),
                "vt_malicious": verdict.get("malicious", 0),
                "max_cvss": float(max_cvss),
                "reasons": reasons,
                "action": ""
            })

    # DNS флуд
    for (host, domain), count in dns_counts.items():
        if count >= DNS_THRESHOLD:
            threats.append({
                "type": "dns_flood",
                "object": domain,
                "host": host,
                "events": int(count),
                "alerts": 0,
                "vt_malicious": 0,
                "max_cvss": 0.0,
                "reasons": [f"{count} DNS запросов к {domain} с {host} (порог {DNS_THRESHOLD})"],
                "action": ""
            })

    # опасные CVE
    for cve_id, info in cve_results.items():
        if info["cvss"] >= CVSS_THRESHOLD:
            threats.append({
                "type": "dangerous_cve",
                "object": cve_id,
                "host": "",
                "events": 0,
                "alerts": 0,
                "vt_malicious": 0,
                "max_cvss": float(info["cvss"]),
                "reasons": [f"CVSS {info['cvss']} >= {CVSS_THRESHOLD}: {info['title'] or 'нет описания'}"],
                "action": ""
            })

    print(f"[+] найдено угроз: {len(threats)}")
    return threats


def notify(subject, text):
    """отправляем уведомление"""
    msg = f"{subject}\n{text}"
    print(f"[УВЕДОМЛЕНИЕ] {subject}")

    with (OUTPUT_DIR / "notifications.log").open("a", encoding="utf-8") as f:
        f.write(f"{datetime.now().isoformat(timespec='seconds')} | {msg}\n")

    if TELEGRAM_TOKEN and TELEGRAM_CHAT_ID:
        try:
            requests.post(f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage",
                         json={"chat_id": TELEGRAM_CHAT_ID, "text": msg}, timeout=TIMEOUT)
            print("[+] отправлено в Telegram")
        except requests.RequestException as exc:
            print(f"[!] Telegram не работает ({exc})")
    else:
        print("[i] уведомление имитировано (запись в журнал)")


def respond(threats):
    """реагируем на угрозы"""
    blocked = []

    for threat in threats:
        reason_text = "; ".join(threat["reasons"])

        if threat["type"] == "suspicious_ip":
            print(f"\n[УГРОЗА] подозрительный IP {threat['object']}: {reason_text}")
            print(f"[РЕАГИРОВАНИЕ] блокируем IP {threat['object']} (имитация)")
            threat["action"] = "имитация блокировки IP + уведомление"
            blocked.append(threat["object"])
            notify(f"Заблокирован IP {threat['object']}", reason_text)

        elif threat["type"] == "dns_flood":
            print(f"\n[УГРОЗА] DNS-флуд: {threat['object']}: {reason_text}")
            threat["action"] = "уведомление аналитика"
            notify(f"DNS-флуд {threat['object']}", reason_text)

        else:  # dangerous_cve
            print(f"\n[УГРОЗА] уязвимость {threat['object']}: {reason_text}")
            threat["action"] = "уведомление: нужно обновить ПО"
            notify(f"Уязвимость {threat['object']} (CVSS {threat['max_cvss']})", reason_text)

    blocked = sorted(set(blocked))
    if blocked:
        (OUTPUT_DIR / "blocked_ips.txt").write_text("\n".join(blocked) + "\n", encoding="utf-8")

    return blocked


def save_report(threats, stats, vt_results, cve_results, dns_counts, blocked, events_count):
    """сохраняем отчёт в JSON и CSV"""
    report = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "sources": {
            "suricata_log": str(LOG_FILE),
            "virustotal": "api" if VT_API_KEY else "демо " + str(VT_DEMO_FILE),
            "vulners": "api" if VULNERS_API_KEY else "демо " + str(VULNERS_DEMO_FILE),
        },
        "thresholds": {
            "cvss": CVSS_THRESHOLD,
            "vt_malicious": VT_MALICIOUS_THRESHOLD,
            "dns_queries": DNS_THRESHOLD
        },
        "summary": {
            "events_analyzed": events_count,
            "external_ips": len(stats),
            "threats_found": len(threats),
            "blocked_ips": blocked,
        },
        "threats": threats,
        "ip_activity": json.loads(stats.to_json(orient="records")),
        "virustotal": list(vt_results.values()),
        "vulners": list(cve_results.values()),
        "dns_activity": [{"host": h, "domain": d, "queries": int(c)}
                        for (h, d), c in dns_counts.items()],
    }

    (OUTPUT_DIR / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding="utf-8")

    # CSV
    table = pd.DataFrame(threats, columns=["type", "object", "host", "events", "alerts",
                                           "vt_malicious", "max_cvss", "action", "reasons"])
    if not table.empty:
        table["reasons"] = table["reasons"].apply(lambda x: "; ".join(x))
    table.to_csv(OUTPUT_DIR / "report.csv", index=False, encoding="utf-8-sig")

    print(f"\n[+] отчёт сохранён: {OUTPUT_DIR / 'report.json'} и {OUTPUT_DIR / 'report.csv'}")


def plot_top_ips(stats, vt_results):
    """рисуем график топ IP"""
    top = stats.head(TOP_N)
    plt.figure(figsize=(9, 5))

    if top.empty:
        plt.text(0.5, 0.5, "нет данных", ha="center", va="center")
        plt.axis("off")
    else:
        colors = ["#d32f2f" if vt_results.get(ip, {}).get("malicious", 0) >= VT_MALICIOUS_THRESHOLD
                  else "#1976d2" for ip in top["external_ip"]]
        bars = plt.bar(top["external_ip"], top["events"], color=colors)

        for bar, val in zip(bars, top["events"]):
            plt.text(bar.get_x() + bar.get_width() / 2, val + 0.2, str(int(val)), ha="center")

        plt.title(f"Топ-{len(top)} внешних IP (красный = вредоносный по VT)")
        plt.ylabel("событий")
        plt.xticks(rotation=20, ha="right")
        plt.grid(axis="y", linestyle="--", alpha=0.3)

    plt.tight_layout()
    path = OUTPUT_DIR / "top_ips.png"
    plt.savefig(path, dpi=150)
    plt.close()
    print(f"[+] график сохранён: {path}")


def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    print("=" * 78)
    print("МОНИТОРИНГ УГРОЗ")
    print("=" * 78)

    # этап 1: сбор данных
    events = load_suricata_events(LOG_FILE)
    stats, dns_counts, cve_ids = analyze_logs(events)

    # проверяем что колонка есть, иначе будет KeyError
    if "external_ip" in stats.columns and len(stats) > 0:
        vt_results = {ip: check_ip_virustotal(ip) for ip in stats["external_ip"]}
    else:
        vt_results = {}
    cve_results = {cve: check_cve_vulners(cve) for cve in cve_ids}

    print(f"[+] VirusTotal проверено IP: {len(vt_results)}, Vulners проверено CVE: {len(cve_results)}")

    # этап 2: анализ
    threats = detect_threats(stats, vt_results, dns_counts, cve_results)

    # этап 3: реагирование
    blocked = respond(threats)

    # этап 4: отчёт и график
    save_report(threats, stats, vt_results, cve_results, dns_counts, blocked, len(events))
    plot_top_ips(stats, vt_results)

    print("\n" + "=" * 78)
    print("ИТОГИ")
    print("=" * 78)
    if threats:
        print(pd.DataFrame(threats)[["type", "object", "max_cvss", "action"]].to_string(index=False))
    else:
        print("угроз не найдено")
    print(f"\nсобытий: {len(events)}, угроз: {len(threats)}, заблокировано: {len(blocked)}")


if __name__ == "__main__":
    main()
