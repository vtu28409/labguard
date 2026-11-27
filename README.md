# LabGuard — Centralized Web Prototype with Lab-PC Agents

LabGuard has two parts:

- **Server** (`app.py`): web dashboard + detection, impact analysis, containment, verification and rollback.
- **Agent** (`agent.py`): runs on each lab PC, reports requests to the server, and acts on the verdict.

## Run the server locally

    pip install -r requirements.txt
    set LABGUARD_AGENT_TOKEN=test123        (PowerShell: $env:LABGUARD_AGENT_TOKEN="test123")
    python app.py

Open http://localhost:5000. Default dashboard password: `labguard`
(override with env var `LABGUARD_PASSWORD`; also set `SECRET_KEY`).

If `pip` is blocked on your PC, use `python -m pip install ...` instead.

## Deploy the server (Render)

New Web Service → connect GitHub repo →
Build: `pip install -r requirements.txt`
Start: `gunicorn app:app --workers 1 --threads 32 --timeout 120`
Environment variables: `LABGUARD_PASSWORD`, `SECRET_KEY`, `LABGUARD_AGENT_TOKEN`.
For a lab: `LABGUARD_CLIENT_COUNT` (pre-listed PCs named `Lab PC 1..N`, default 50; set 0 if agents use hostnames),
`LABGUARD_MAX_CLIENTS` (cap, default 200), `LABGUARD_AUTO_REGISTER=0` to refuse unknown PC names.

Keep `--workers 1`: state is held in memory (move it to PostgreSQL before scaling).
State resets whenever the service restarts.

## Run the agent on a lab PC

    pip install -r agent_requirements.txt
    python agent.py --server https://YOUR-APP.onrender.com --token YOUR_TOKEN ^
        --client "Lab PC 1" --watch 192.168.1.50:80

- `--client` must match a client name on the server (`Lab PC 1`, `Lab PC 2`, `Lab PC 3`).
- `--watch` is the protected service (`ip:port`). Never point it at the LabGuard server itself.
- The token must equal the server's `LABGUARD_AGENT_TOKEN`.

### Dry-run (default)

The agent only reports and prints what it **would** block. Nothing on the PC is changed.

### Real blocking (needs the lab admin's permission)

Real blocking is a separate switch. Add `--enforce` and run as Administrator (Windows) or root (Linux).
The agent then asks the admin to type the approval phrase `I HAVE ADMIN PERMISSION`
(or set it in env var `LABGUARD_ADMIN_APPROVAL`). Without it, the agent stays in dry-run.

While enforcing, the agent adds a firewall rule blocking outbound traffic to the watched IP for the
restriction time, then removes it. The rule is also removed when the agent exits.
Test on one PC first.

## Local test (no lab PCs needed)

1. Terminal 1: server (above).
2. Terminal 2: `python -m http.server 8080`
3. Terminal 3: `python agent.py --server http://localhost:5000 --token test123 --client "Lab PC 1" --watch 127.0.0.1:8080`
4. Terminal 4: run `curl.exe http://127.0.0.1:8080` three times quickly.

Expected: two "Allowed", then containment and "DRY-RUN: would block".

## Rolling out to a 50-PC lab

1. Deploy the server (above). Choose how PCs are named:
   - **Hostnames (easiest):** agents default to the PC's hostname and register themselves. Set `LABGUARD_CLIENT_COUNT=0` so the dashboard doesn't list 50 empty `Lab PC N` cards.
   - **`Lab PC 1..50`:** keep the default count and pass `--client "Lab PC 7"` on each PC.
2. Put `agent.py` and `agent_requirements.txt` on a shared drive or push them with your imaging tool, and run `pip install -r agent_requirements.txt` on each PC.
3. Set machine-wide environment variables on each PC (admin command prompt):

        setx /M LABGUARD_SERVER "https://YOUR-APP.onrender.com"
        setx /M LABGUARD_AGENT_TOKEN "YOUR_TOKEN"
        setx /M LABGUARD_WATCH "192.168.1.50:80"

4. Start the agent at boot, hidden, as SYSTEM (dry-run):

        schtasks /create /tn LabGuardAgent /sc onstart /ru SYSTEM /rl HIGHEST /tr "python C:\LabGuard\agent.py"

5. **Pilot on 2-3 PCs first, in dry-run.** Watch the dashboard, tune thresholds (`/api/config` or the `LABGUARD_THRESHOLD`/`LABGUARD_WINDOW` env vars - the defaults of 3 requests per 10 s are demo values and a normal browser page load can trip them), then roll out to all 50.
6. Only switch on `--enforce` (plus `LABGUARD_ADMIN_APPROVAL`) after the lab admin agrees.
