"""LabGuard - Centralized Web Prototype with Simulated Lab Clients."""
import hmac
import os
import time
import threading
from functools import wraps

import networkx as nx
from flask import Flask, jsonify, redirect, render_template, request, session, url_for

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-change-me")
PASSWORD = os.environ.get("LABGUARD_PASSWORD", "labguard")  # set a real one when hosting

AGENT_TOKEN = os.environ.get("LABGUARD_AGENT_TOKEN", "")  # shared secret for lab-PC agents

THRESHOLD = 3            # requests allowed inside the window before alert
WINDOW_SECONDS = 10      # sliding window length
RESTRICT_SECONDS = 30    # containment duration

lock = threading.Lock()

# ---------------------------------------------------------------- model
CLIENT_DEFS = {
    "Lab PC 1": "192.168.1.101",
    "Lab PC 2": "192.168.1.102",
    "Lab PC 3": "192.168.1.103",
}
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
    return {
        "clients": {
            n: {"ip": ip, "requests": [], "total": 0, "alert": False,
                "restricted_until": 0.0, "history": []}
            for n, ip in CLIENT_DEFS.items()
        },
        "service_up": {s: True for s in SERVICES},   # simulated health (fault injection)
        "log": [],
    }


STATE = fresh_state()


def now():
    return time.time()


def log(client, msg, level="info"):
    entry = {"t": time.strftime("%H:%M:%S"), "msg": msg, "level": level}
    STATE["log"].insert(0, entry)
    del STATE["log"][100:]
    if client:
        c = STATE["clients"][client]
        c["history"].insert(0, entry)
        del c["history"][50:]


def is_restricted(name):
    return STATE["clients"][name]["restricted_until"] > now()


def expire_restrictions():
    for n, c in STATE["clients"].items():
        if c["restricted_until"] and c["restricted_until"] <= now():
            c["restricted_until"] = 0.0
            c["alert"] = False
            c["requests"].clear()
            log(n, f"{n}: restriction ended, access restored.")


# ---------------------------------------------------------------- dependency logic
def service_availability(restricted):
    """A service is Available if it is healthy AND reachable from at least one
    non-restricted client through the dependency graph (so every dependency on
    the path, e.g. Web Service for the Database, must also be healthy)."""
    active = [n for n in CLIENT_DEFS if n not in restricted]
    result = {}
    for svc in SERVICES:
        ok = STATE["service_up"][svc]
        reachable = False
        if ok:
            for c in active:
                for path in nx.all_simple_paths(GRAPH, c, svc):
                    if all(STATE["service_up"].get(p, True) for p in path[1:]):
                        reachable = True
                        break
                if reachable:
                    break
        result[svc] = reachable
    return result


def impact_analysis(target):
    """Simulate restricting `target` and report which services stay available."""
    restricted_now = {n for n in CLIENT_DEFS if is_restricted(n)}
    before = service_availability(restricted_now)
    after = service_availability(restricted_now | {target})
    broken = [s for s in SERVICES if before[s] and not after[s]]
    return {"before": before, "after": after, "broken": broken, "safe": not broken}


def label(avail):
    return {s: ("Available" if v else "UNAVAILABLE") for s, v in avail.items()}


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


def public_state():
    expire_restrictions()
    t = now()
    clients = {}
    for n, c in STATE["clients"].items():
        remaining = max(0, int(round(c["restricted_until"] - t))) if c["restricted_until"] else 0
        window = [r for r in c["requests"] if t - r < WINDOW_SECONDS]
        clients[n] = {"ip": c["ip"], "total": c["total"], "in_window": len(window),
                      "alert": c["alert"], "restricted": remaining > 0,
                      "seconds_left": remaining, "history": c["history"][:15]}
    restricted = {n for n in CLIENT_DEFS if clients[n]["restricted"]}
    return {
        "clients": clients,
        "services": label(service_availability(restricted)),
        "service_up": STATE["service_up"],
        "log": STATE["log"][:30],
        "config": {"threshold": THRESHOLD, "window": WINDOW_SECONDS, "restrict": RESTRICT_SECONDS},
        "graph": {"nodes": list(GRAPH.nodes), "edges": list(GRAPH.edges)},
    }


@app.route("/api/state")
@login_required
def api_state():
    with lock:
        return jsonify(public_state())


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
    if name not in CLIENT_DEFS:
        return jsonify(error="unknown client"), 400
    out = process_request(name)
    out["restrict_seconds"] = out["state"]["clients"][name]["seconds_left"]
    return jsonify(out)


@app.route("/api/agent/heartbeat", methods=["POST"])
@agent_required
def api_agent_heartbeat():
    name = (request.get_json(silent=True) or {}).get("client")
    if name not in CLIENT_DEFS:
        return jsonify(error="unknown client"), 400
    with lock:
        expire_restrictions()
        left = max(0, int(round(STATE["clients"][name]["restricted_until"] - now())))
    return jsonify(client=name, restrict_seconds=left)


def process_request(name):
    with lock:
        expire_restrictions()
        c = STATE["clients"][name]
        out = {"client": name, "ip": c["ip"], "steps": []}

        if is_restricted(name):
            log(name, f"{name}: request BLOCKED (restricted).", "warn")
            out.update(status="blocked", result="Request blocked - client is restricted.")
            out["state"] = public_state()
            return out

        t = now()
        c["requests"] = [r for r in c["requests"] if t - r < WINDOW_SECONDS] + [t]
        c["total"] += 1
        n = len(c["requests"])

        if n < THRESHOLD:
            log(name, f"{name}: request {n} allowed.")
            out.update(status="allowed", request_no=n, result=f"Request {n}: Allowed")
            out["state"] = public_state()
            return out

        # ---- threshold exceeded -> detect, analyse, contain, verify, rollback
        c["alert"] = True
        log(name, f"{name}: request {n} - threshold exceeded, ALERT.", "alert")
        out.update(status="threshold", request_no=n)

        impact = impact_analysis(name)
        out["impact"] = {"before": label(impact["before"]), "after": label(impact["after"]),
                         "broken": impact["broken"], "safe": impact["safe"]}

        if not impact["safe"]:
            log(name, f"{name}: containment REFUSED - would take down {', '.join(impact['broken'])}.", "warn")
            out.update(action="refused",
                       result="Containment refused: restricting this client would make "
                              + ", ".join(impact["broken"]) + " unavailable. Escalate to an administrator.")
            out["state"] = public_state()
            return out

        c["restricted_until"] = now() + RESTRICT_SECONDS
        log(name, f"{name}: restricted for {RESTRICT_SECONDS}s.", "alert")

        restricted = {x for x in CLIENT_DEFS if is_restricted(x)}
        verify = service_availability(restricted)
        out["verification"] = label(verify)
        failed = [s for s, ok in verify.items() if not ok]

        if failed:   # rollback
            c["restricted_until"] = 0.0
            log(name, f"{name}: ROLLBACK - {', '.join(failed)} unavailable after containment; restriction removed.", "warn")
            out.update(action="rolled_back",
                       result="Rollback performed: " + ", ".join(failed) + " unavailable after containment.")
        else:
            out.update(action="contained",
                       result=f"Safe containment successful. {name} restricted for {RESTRICT_SECONDS} seconds.")
        out["state"] = public_state()
        return out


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
    name = (request.get_json(silent=True) or {}).get("client")
    if name not in CLIENT_DEFS:
        return jsonify(error="unknown client"), 400
    with lock:
        c = STATE["clients"][name]
        c.update(restricted_until=0.0, alert=False)
        c["requests"].clear()
        log(name, f"{name}: manually released by administrator.")
        return jsonify(public_state())


@app.route("/api/reset", methods=["POST"])
@login_required
def api_reset():
    global STATE
    with lock:
        STATE = fresh_state()
        return jsonify(public_state())


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)