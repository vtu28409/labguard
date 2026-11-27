"""LabGuard - Centralized Web Prototype with Simulated Lab Clients.

New in this version
  * Live dashboard   : /api/stream (server-sent events) + /live page
  * Notifications    : dashboard toasts, e-mail (SMTP) and Telegram
  * Detection        : burst + sustained (slow-and-low) rules, progressive
                       restriction time for repeat offenders, whitelist,
                       settings changeable at runtime
  * Rollback         : verification rollback, watchdog auto-rollback,
                       manual rollback, release-all, rollback history
  * Agent status     : heartbeat tracking (online/offline per lab PC)
"""
import hmac
import json
import os
import re
import smtplib
import threading
import time
import urllib.parse
import urllib.request
from email.message import EmailMessage
from functools import wraps

import networkx as nx
from flask import (Flask, Response, jsonify, redirect, render_template,
                   request, session, stream_with_context, url_for)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-change-me")
PASSWORD = os.environ.get("LABGUARD_PASSWORD", "labguard")  # set a real one when hosting
AGENT_TOKEN = os.environ.get("LABGUARD_AGENT_TOKEN", "")    # shared secret for lab-PC agents


def env_int(name, default):
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


# Runtime-changeable detection settings (see /api/config)
CFG = {
    "threshold": env_int("LABGUARD_THRESHOLD", 3),            # burst: requests inside `window`
    "window": env_int("LABGUARD_WINDOW", 10),
    "long_threshold": env_int("LABGUARD_LONG_THRESHOLD", 12),  # sustained: requests inside `long_window`
    "long_window": env_int("LABGUARD_LONG_WINDOW", 60),
    "restrict": env_int("LABGUARD_RESTRICT", 30),              # first-offense containment seconds
}
MAX_RESTRICT = 600        # cap for progressive containment
OFFENSE_RESET = 600       # seconds without an offense before the client is forgiven
NOTIFY_COOLDOWN = 60      # seconds between identical notifications
AGENT_ONLINE_SECONDS = 15
CLIENT_COUNT = max(0, env_int("LABGUARD_CLIENT_COUNT", 50))   # lab PCs pre-listed as 'Lab PC 1..N'
MAX_CLIENTS = env_int("LABGUARD_MAX_CLIENTS", 200)             # hard cap for auto-registered PCs
AUTO_REGISTER = os.environ.get("LABGUARD_AUTO_REGISTER", "1") != "0"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,39}$")

lock = threading.Lock()
change = threading.Condition()   # wakes live-stream listeners when state changes
_last_notify = {}
_log_id = 0

# ---------------------------------------------------------------- model
CLIENT_DEFS = {f"Lab PC {i}": f"192.168.1.{100 + i}" for i in range(1, CLIENT_COUNT + 1)}
SERVICES = ["Web Service", "Database Service", "File Service"]


def build_graph():
    g = nx.DiGraph()
    for name, ip in CLIENT_DEFS.items():
        g.add_node(name, kind="client", ip=ip)
        g.add_edge(name, "Web Service")
    g.add_node("Web Service", kind="service")
    g.add_node("Database Service", kind="service")
    g.add_node("File Service", kind="service")
    g.add_edge("Web Service", "Database Service")
    g.add_edge("Web Service", "File Service")
    return g


GRAPH = build_graph()


def fresh_state():
    wl = {n.strip() for n in os.environ.get("LABGUARD_WHITELIST", "").split(",")}
    return {
        "clients": {
            n: {"ip": ip, "requests": [], "total": 0, "alert": False,
                "restricted_until": 0.0, "restricted_at": 0.0,
                "offenses": 0, "last_offense": 0.0, "history": []}
            for n, ip in CLIENT_DEFS.items()
        },
        "service_up": {s: True for s in SERVICES},   # simulated health (fault injection)
        "whitelist": {n for n in wl if n in CLIENT_DEFS},
        "agents": {},                                # name -> {last_seen, mode}
        "rollbacks": [],
        "log": [],
    }


STATE = fresh_state()


def now():
    return time.time()


def bump():
    with change:
        change.notify_all()


def log(client, msg, level="info"):
    global _log_id
    _log_id += 1
    entry = {"id": _log_id, "t": time.strftime("%H:%M:%S"), "msg": msg, "level": level}
    STATE["log"].insert(0, entry)
    del STATE["log"][100:]
    if client:
        c = STATE["clients"][client]
        c["history"].insert(0, entry)
        del c["history"][50:]
    bump()


# ---------------------------------------------------------------- notifications
def _smtp_ready():
    return all(os.environ.get(k) for k in ("SMTP_HOST", "SMTP_USER", "SMTP_PASS", "NOTIFY_EMAIL_TO"))


def _telegram_ready():
    return all(os.environ.get(k) for k in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"))


def _send_external(subject, body):
    """Runs in a background thread so a slow mail server never blocks requests."""
    if _smtp_ready():
        try:
            msg = EmailMessage()
            msg["Subject"], msg["From"] = subject, os.environ["SMTP_USER"]
            msg["To"] = os.environ["NOTIFY_EMAIL_TO"]
            msg.set_content(body)
            with smtplib.SMTP(os.environ["SMTP_HOST"], env_int("SMTP_PORT", 587), timeout=10) as s:
                s.starttls()
                s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASS"])
                s.send_message(msg)
        except Exception as e:                      # noqa: BLE001
            print("e-mail notification failed:", e)
    if _telegram_ready():
        try:
            url = f"https://api.telegram.org/bot{os.environ['TELEGRAM_BOT_TOKEN']}/sendMessage"
            data = urllib.parse.urlencode({"chat_id": os.environ["TELEGRAM_CHAT_ID"],
                                           "text": subject + "\n" + body}).encode()
            urllib.request.urlopen(url, data=data, timeout=10).read()
        except Exception as e:                      # noqa: BLE001
            print("telegram notification failed:", e)


def notify(kind, client, msg, force=False):
    """kind: contained | refused | rolled_back | test. De-duplicated per client+kind."""
    key = (kind, client)
    if not force and now() - _last_notify.get(key, 0) < NOTIFY_COOLDOWN:
        return
    _last_notify[key] = now()
    subject = f"[LabGuard] {kind.replace('_', ' ')}: {client}"
    threading.Thread(target=_send_external, args=(subject, msg), daemon=True).start()


# ---------------------------------------------------------------- rollback
def rollback(name, reason, auto, clear):
    """Remove a restriction and record it. `clear` also resets the alert/request
    counters (manual release); automatic rollbacks keep them so a client that
    keeps attacking is detected again and escalated."""
    c = STATE["clients"][name]
    c["restricted_until"] = 0.0
    if clear:
        c["alert"] = False
        c["requests"].clear()
    STATE["rollbacks"].insert(0, {"t": time.strftime("%H:%M:%S"), "client": name,
                                  "reason": reason, "by": "system" if auto else "administrator"})
    del STATE["rollbacks"][20:]
    log(name, f"{name}: ROLLBACK - {reason}", "warn" if auto else "info")
    if auto:
        notify("rolled_back", name, f"{name}: restriction removed automatically. {reason}")


def is_restricted(name):
    return STATE["clients"][name]["restricted_until"] > now()


def expire_restrictions():
    for n, c in STATE["clients"].items():
        if c["restricted_until"] and c["restricted_until"] <= now():
            c["restricted_until"] = 0.0
            c["alert"] = False
            c["requests"].clear()
            log(n, f"{n}: restriction ended, access restored.")


def watchdog():
    """Continuous verification: if a service that would be reachable with no
    restrictions is unreachable now, undo the newest restriction(s) until it is."""
    base = service_availability(set())
    while True:
        cur = {n for n in CLIENT_DEFS if is_restricted(n)}
        if not cur:
            return
        now_av = service_availability(cur)
        broken = [s for s in SERVICES if base[s] and not now_av[s]]
        if not broken:
            return
        newest = max(cur, key=lambda x: STATE["clients"][x]["restricted_at"])
        rollback(newest, f"watchdog: {', '.join(broken)} unavailable while restricted - restriction removed.",
                 auto=True, clear=False)


def housekeeping():
    expire_restrictions()
    watchdog()


# ---------------------------------------------------------------- dependency logic
def service_availability(restricted):
    """A service is Available if it is healthy AND reachable from at least one
    non-restricted client through the dependency graph (every dependency on the
    path, e.g. Web Service for the Database, must also be healthy).
    One multi-source traversal, so cost stays tiny even with 50+ clients."""
    up = STATE["service_up"]
    frontier = [n for n in CLIENT_DEFS if n not in restricted]
    seen = set(frontier)
    while frontier:
        node = frontier.pop()
        for nxt in GRAPH.successors(node):
            if nxt not in seen and up.get(nxt, True):
                seen.add(nxt)
                frontier.append(nxt)
    return {svc: bool(up[svc]) and svc in seen for svc in SERVICES}


def impact_analysis(target):
    """Simulate restricting `target` and report which services stay available."""
    restricted_now = {n for n in CLIENT_DEFS if is_restricted(n)}
    before = service_availability(restricted_now)
    after = service_availability(restricted_now | {target})
    broken = [s for s in SERVICES if before[s] and not after[s]]
    return {"before": before, "after": after, "broken": broken, "safe": not broken}


def label(avail):
    return {s: ("Available" if v else "UNAVAILABLE") for s, v in avail.items()}


# ---------------------------------------------------------------- registration
def ensure_client(name, ip=None):
    """Return True if `name` is (now) a known client. Unknown names are
    auto-registered (agents default to their hostname) up to MAX_CLIENTS.
    Caller must hold `lock`."""
    if name in CLIENT_DEFS:
        return True
    if not AUTO_REGISTER or not isinstance(name, str) or not NAME_RE.match(name):
        return False
    if len(CLIENT_DEFS) >= MAX_CLIENTS:
        return False
    CLIENT_DEFS[name] = ip or "unknown"
    GRAPH.add_node(name, kind="client", ip=CLIENT_DEFS[name])
    GRAPH.add_edge(name, "Web Service")
    STATE["clients"][name] = {"ip": CLIENT_DEFS[name], "requests": [], "total": 0, "alert": False,
                              "restricted_until": 0.0, "restricted_at": 0.0,
                              "offenses": 0, "last_offense": 0.0, "history": []}
    log(name, f"{name}: new lab PC registered ({CLIENT_DEFS[name]}).")
    return True


def caller_ip():
    fwd = request.headers.get("X-Forwarded-For", "")
    return (fwd.split(",")[0].strip() if fwd else request.remote_addr) or "unknown"


# ---------------------------------------------------------------- auth
def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not session.get("ok"):
            if request.path.startswith("/api/"):
                return jsonify(error="login required"), 401
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapper


def agent_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        auth = request.headers.get("Authorization", "")
        if not AGENT_TOKEN or not hmac.compare_digest(auth, "Bearer " + AGENT_TOKEN):
            return jsonify(error="bad or missing agent token"), 401
        return fn(*a, **kw)
    return wrapper


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        if request.form.get("password") == PASSWORD:
            session["ok"] = True
            return redirect(url_for("index"))
        error = "Wrong password"
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------- routes
@app.route("/")
@login_required
def index():
    return render_template("index.html", clients=CLIENT_DEFS)


@app.route("/live")
@login_required
def live():
    return render_template("live.html", clients=CLIENT_DEFS)


def public_state():
    housekeeping()
    t = now()
    clients = {}
    for n, c in STATE["clients"].items():
        remaining = max(0, int(round(c["restricted_until"] - t))) if c["restricted_until"] else 0
        window = [r for r in c["requests"] if t - r < CFG["window"]]
        clients[n] = {"ip": c["ip"], "total": c["total"], "in_window": len(window),
                      "in_long_window": len([r for r in c["requests"] if t - r < CFG["long_window"]]),
                      "alert": c["alert"], "restricted": remaining > 0,
                      "seconds_left": remaining, "offenses": c["offenses"],
                      "whitelisted": n in STATE["whitelist"],
                      "history": c["history"][:15]}
    restricted = {n for n in CLIENT_DEFS if clients[n]["restricted"]}
    agents = {}
    for n in CLIENT_DEFS:
        a = STATE["agents"].get(n)
        agents[n] = {"online": bool(a) and t - a["last_seen"] < AGENT_ONLINE_SECONDS,
                     "mode": a["mode"] if a else None}
    return {
        "clients": clients,
        "agents": agents,
        "services": label(service_availability(restricted)),
        "service_up": STATE["service_up"],
        "log": STATE["log"][:30],
        "rollbacks": STATE["rollbacks"][:10],
        "notify": {"email": _smtp_ready(), "telegram": _telegram_ready()},
        "config": {"threshold": CFG["threshold"], "window": CFG["window"],
                   "restrict": CFG["restrict"], "long_threshold": CFG["long_threshold"],
                   "long_window": CFG["long_window"]},
        "graph": {"nodes": list(GRAPH.nodes), "edges": list(GRAPH.edges)},
    }


@app.route("/api/state")
@login_required
def api_state():
    with lock:
        return jsonify(public_state())


@app.route("/api/stream")
@login_required
def api_stream():
    """Server-sent events: a fresh state immediately on every change, and at
    least once a second (so countdowns stay live)."""
    def gen():
        while True:
            with lock:
                payload = json.dumps(public_state())
            yield f"data: {payload}\n\n"
            with change:
                change.wait(timeout=1.0)
            time.sleep(0.4)          # with 50 PCs, state changes constantly - cap push rate
    return Response(stream_with_context(gen()), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/api/request", methods=["POST"])
@login_required
def api_request():
    name = (request.get_json(silent=True) or {}).get("client")
    if name not in CLIENT_DEFS:
        return jsonify(error="unknown client"), 400
    return jsonify(process_request(name))


@app.route("/api/agent/report", methods=["POST"])
@agent_required
def api_agent_report():
    """Called by agent.py on a lab PC each time it sees a request. Returns the
    decision; the agent decides (dry-run vs enforce) what to do locally."""
    data = request.get_json(silent=True) or {}
    name = data.get("client")
    with lock:
        if not ensure_client(name, caller_ip()):
            return jsonify(error="unknown client"), 400
    out = process_request(name)
    slim = {k: out.get(k) for k in ("client", "status", "result", "action", "reason") if k in out}
    slim["restrict_seconds"] = out["state"]["clients"][name]["seconds_left"]
    return jsonify(slim)         # no full dashboard state: 50 PCs x big payloads adds up


@app.route("/api/agent/heartbeat", methods=["POST"])
@agent_required
def api_agent_heartbeat():
    data = request.get_json(silent=True) or {}
    name = data.get("client")
    with lock:
        if not ensure_client(name, caller_ip()):
            return jsonify(error="unknown client"), 400
        housekeeping()
        STATE["agents"][name] = {"last_seen": now(), "mode": data.get("mode", "unknown")}
        left = max(0, int(round(STATE["clients"][name]["restricted_until"] - now())))
    return jsonify(client=name, restrict_seconds=left)


def process_request(name):
    with lock:
        housekeeping()
        c = STATE["clients"][name]
        out = {"client": name, "ip": c["ip"], "steps": []}

        if is_restricted(name):
            log(name, f"{name}: request BLOCKED (restricted).", "warn")
            out.update(status="blocked", result="Request blocked - client is restricted.")
            out["state"] = public_state()
            return out

        t = now()
        keep = max(CFG["window"], CFG["long_window"])
        c["requests"] = [r for r in c["requests"] if t - r < keep] + [t]
        c["total"] += 1
        n = len([r for r in c["requests"] if t - r < CFG["window"]])
        n_long = len([r for r in c["requests"] if t - r < CFG["long_window"]])

        burst = n >= CFG["threshold"]
        sustained = n_long >= CFG["long_threshold"]
        if not (burst or sustained):
            log(name, f"{name}: request {n} allowed.")
            out.update(status="allowed", request_no=n, result=f"Request {n}: Allowed")
            out["state"] = public_state()
            return out

        # ---- threshold exceeded -> detect, analyse, contain, verify, rollback
        reason = "burst" if burst else "sustained"
        detail = (f"{n} requests in {CFG['window']}s" if burst
                  else f"{n_long} requests in {CFG['long_window']}s")
        out.update(status="threshold", request_no=n, reason=reason)

        if name in STATE["whitelist"]:
            log(name, f"{name}: {detail} ({reason}) - whitelisted, not contained.")
            out.update(action="whitelisted",
                       result="Threshold exceeded but this client is whitelisted - not contained.")
            out["state"] = public_state()
            return out

        c["alert"] = True
        log(name, f"{name}: {detail} - {reason} threshold exceeded, ALERT.", "alert")

        impact = impact_analysis(name)
        out["impact"] = {"before": label(impact["before"]), "after": label(impact["after"]),
                         "broken": impact["broken"], "safe": impact["safe"]}

        if not impact["safe"]:
            log(name, f"{name}: containment REFUSED - would take down {', '.join(impact['broken'])}.", "warn")
            notify("refused", name, f"{detail}. Containment refused: it would take down "
                                    + ", ".join(impact["broken"]) + ". Administrator action needed.")
            out.update(action="refused",
                       result="Containment refused: restricting this client would make "
                              + ", ".join(impact["broken"]) + " unavailable. Escalate to an administrator.")
            out["state"] = public_state()
            return out

        # progressive containment: 30s, 120s, 480s ... capped; forgiven after a quiet period
        if t - c["last_offense"] > OFFENSE_RESET:
            c["offenses"] = 0
        duration = min(CFG["restrict"] * (4 ** c["offenses"]), MAX_RESTRICT)
        c["offenses"] += 1
        c["last_offense"] = t
        c["restricted_until"] = now() + duration
        c["restricted_at"] = now()
        log(name, f"{name}: restricted for {duration}s (offense #{c['offenses']}).", "alert")

        restricted = {x for x in CLIENT_DEFS if is_restricted(x)}
        verify = service_availability(restricted)
        out["verification"] = label(verify)
        failed = [s for s, ok in verify.items() if not ok]

        if failed:   # rollback
            rollback(name, f"{', '.join(failed)} unavailable after containment; restriction removed.",
                     auto=True, clear=False)
            c["offenses"] = max(0, c["offenses"] - 1)
            out.update(action="rolled_back",
                       result="Rollback performed: " + ", ".join(failed) + " unavailable after containment.")
        else:
            notify("contained", name, f"{detail} ({reason}). Restricted for {duration}s "
                                      f"(offense #{c['offenses']}).")
            out.update(action="contained",
                       result=f"Safe containment successful. {name} restricted for {duration} seconds.")
        out["state"] = public_state()
        return out


# ---------------------------------------------------------------- admin actions
@app.route("/api/fault", methods=["POST"])
@login_required
def api_fault():
    """Fault injection: mark a service down/up to demonstrate verification + rollback."""
    data = request.get_json(silent=True) or {}
    svc, up = data.get("service"), bool(data.get("up"))
    if svc not in SERVICES:
        return jsonify(error="unknown service"), 400
    with lock:
        STATE["service_up"][svc] = up
        log(None, f"{svc} set {'UP' if up else 'DOWN (simulated fault)'}.", "info" if up else "warn")
        return jsonify(public_state())


@app.route("/api/release", methods=["POST"])
@login_required
def api_release():
    """Manual rollback of one client's restriction (also forgives past offenses)."""
    name = (request.get_json(silent=True) or {}).get("client")
    if name not in CLIENT_DEFS:
        return jsonify(error="unknown client"), 400
    with lock:
        STATE["clients"][name]["offenses"] = 0
        rollback(name, "released by administrator.", auto=False, clear=True)
        return jsonify(public_state())


@app.route("/api/release_all", methods=["POST"])
@login_required
def api_release_all():
    with lock:
        for n in CLIENT_DEFS:
            if is_restricted(n):
                STATE["clients"][n]["offenses"] = 0
                rollback(n, "released by administrator (release all).", auto=False, clear=True)
        return jsonify(public_state())


@app.route("/api/whitelist", methods=["POST"])
@login_required
def api_whitelist():
    data = request.get_json(silent=True) or {}
    name = data.get("client")
    if name not in CLIENT_DEFS:
        return jsonify(error="unknown client"), 400
    with lock:
        if data.get("on"):
            STATE["whitelist"].add(name)
        else:
            STATE["whitelist"].discard(name)
        log(name, f"{name}: {'added to' if data.get('on') else 'removed from'} whitelist.")
        return jsonify(public_state())


@app.route("/api/config", methods=["POST"])
@login_required
def api_config():
    """Change detection settings at runtime (lost on restart; use env vars to keep)."""
    data = request.get_json(silent=True) or {}
    limits = {"threshold": (1, 1000), "window": (1, 3600), "long_threshold": (1, 10000),
              "long_window": (1, 86400), "restrict": (5, MAX_RESTRICT)}
    new = {}
    for k, (lo, hi) in limits.items():
        if k in data:
            try:
                v = int(data[k])
            except (TypeError, ValueError):
                return jsonify(error=f"{k} must be a whole number"), 400
            if not lo <= v <= hi:
                return jsonify(error=f"{k} must be between {lo} and {hi}"), 400
            new[k] = v
    with lock:
        CFG.update(new)
        log(None, "Detection settings changed: " + ", ".join(f"{k}={v}" for k, v in new.items()))
        return jsonify(public_state())


@app.route("/api/notify/test", methods=["POST"])
@login_required
def api_notify_test():
    notify("test", "dashboard", "This is a test notification from LabGuard.", force=True)
    return jsonify(email=_smtp_ready(), telegram=_telegram_ready())


@app.route("/api/reset", methods=["POST"])
@login_required
def api_reset():
    global STATE
    with lock:
        STATE = fresh_state()
        bump()
        return jsonify(public_state())


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False, threaded=True)
