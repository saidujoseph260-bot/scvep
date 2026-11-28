"""
SCVEP v0.1 - Sovereign Visual Studio (scvep_studio.py)
Author: Joseph Ayomide Saidu (@saidujoseph260)

Zero-dependency mobile web interface for testing SCVEP v0.1 live against
DeepSeek (deepseek-flash / deepseek-v4-pro), Gemini, Groq, OpenAI, or Offline mode.
"""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import threading
import webbrowser

from firewall_core import ContextFirewall, PrivacyLeakError, SliceGrantError
from model_bridge import (
    GeminiRESTAdapter,
    ModelBridgeError,
    ModelRouter,
    OpenAICompatibleAdapter,
)
from vault_core import SecurityTamperError, SovereignVault


# =====================================================================
# INITIALIZE SOVEREIGN VAULT, FIREWALL & DEEPSEEK-READY ROUTER
# =====================================================================
VAULT_LOCK = threading.Lock()
vault = SovereignVault(db_path="scvep_sovereign.db", seed_path="scvep_sovereign.seed")
firewall = ContextFirewall(vault)
router = ModelRouter()

# Register DeepSeek V4 live endpoints (OpenAI-compatible REST format)
router.register(
    OpenAICompatibleAdapter(
        name="deepseek",
        model="deepseek-flash",
        base_url="https://api.deepseek.com/chat/completions",
        timeout=45,
    ),
    set_active=False,
)
router.register(
    OpenAICompatibleAdapter(
        name="deepseek-pro",
        model="deepseek-v4-pro",
        base_url="https://api.deepseek.com/chat/completions",
        timeout=60,
    ),
    set_active=False,
)


# =====================================================================
# GLASSMORPHISM MOBILE-FIRST WEB UI
# =====================================================================
HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>SCVEP v0.1 — Sovereign AI Studio</title>
<style>
  :root {
    --bg: #070b14;
    --card: rgba(17, 25, 40, 0.78);
    --border: rgba(56, 189, 248, 0.22);
    --cyan: #38bdf8;
    --emerald: #10b981;
    --amber: #f59e0b;
    --rose: #f43f5e;
    --text: #f1f5f9;
    --muted: #94a3b8;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  body {
    background: radial-gradient(circle at top right, #0f172a, #070b14 65%);
    color: var(--text);
    min-height: 100vh;
    padding: 14px;
    padding-bottom: 50px;
  }
  .container { max-width: 760px; margin: 0 auto; }
  .glass {
    background: var(--card);
    backdrop-filter: blur(14px);
    -webkit-backdrop-filter: blur(14px);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 16px;
    margin-bottom: 14px;
    box-shadow: 0 10px 30px rgba(0, 0, 0, 0.45);
  }
  .header { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
  .title { font-size: 1.15rem; font-weight: 800; letter-spacing: 0.4px; color: var(--cyan); }
  .subtitle { font-size: 0.78rem; color: var(--muted); margin-top: 2px; }
  .badge {
    font-size: 0.72rem; font-weight: 700; padding: 5px 10px; border-radius: 999px;
    background: rgba(16, 185, 129, 0.16); color: var(--emerald); border: 1px solid rgba(16, 185, 129, 0.35);
  }
  .tabs { display: grid; grid-template-columns: repeat(4, 1fr); gap: 6px; margin-bottom: 14px; }
  .tab-btn {
    background: rgba(15, 23, 42, 0.85); color: var(--muted); border: 1px solid var(--border);
    padding: 10px 6px; border-radius: 12px; font-size: 0.8rem; font-weight: 700; cursor: pointer;
  }
  .tab-btn.active { background: rgba(56, 189, 248, 0.18); color: var(--cyan); border-color: var(--cyan); }
  .panel { display: none; }
  .panel.active { display: block; }
  label { display: block; font-size: 0.78rem; color: var(--muted); margin-bottom: 5px; font-weight: 600; }
  input, select, textarea {
    width: 100%; background: rgba(7, 11, 20, 0.9); color: var(--text);
    border: 1px solid rgba(148, 163, 184, 0.25); border-radius: 10px;
    padding: 10px 12px; font-size: 0.9rem; margin-bottom: 10px; outline: none;
  }
  input:focus, select:focus, textarea:focus { border-color: var(--cyan); }
  .row { display: flex; gap: 8px; }
  .row > * { flex: 1; }
  .btn {
    width: 100%; padding: 11px 14px; border: none; border-radius: 10px;
    font-weight: 700; font-size: 0.9rem; cursor: pointer; transition: 0.15s;
  }
  .btn-primary { background: linear-gradient(135deg, #0284c7, #0ea5e9); color: #fff; }
  .btn-emerald { background: linear-gradient(135deg, #059669, #10b981); color: #fff; }
  .btn-danger {
    background: rgba(244, 63, 94, 0.16); color: var(--rose);
    border: 1px solid rgba(244, 63, 94, 0.35); padding: 5px 9px; font-size: 0.74rem; border-radius: 8px; width: auto;
  }
  .xray-box {
    border-radius: 12px; padding: 12px; margin-top: 10px; font-size: 0.86rem; line-height: 1.5;
    white-space: pre-wrap; word-break: break-word;
  }
  .xray-outbound { background: rgba(245, 158, 11, 0.1); border: 1px solid rgba(245, 158, 11, 0.35); }
  .xray-outbound h4 { color: var(--amber); font-size: 0.78rem; margin-bottom: 6px; text-transform: uppercase; }
  .xray-private { background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.35); }
  .xray-private h4 { color: var(--emerald); font-size: 0.78rem; margin-bottom: 6px; text-transform: uppercase; }
  .xray-receipt { background: rgba(56, 189, 248, 0.08); border: 1px solid rgba(56, 189, 248, 0.3); font-family: monospace; font-size: 0.76rem; }
  .item-card {
    background: rgba(7, 11, 20, 0.75); border: 1px solid rgba(148, 163, 184, 0.18);
    border-radius: 10px; padding: 10px 12px; margin-bottom: 8px;
    display: flex; justify-content: space-between; align-items: center; gap: 10px;
  }
  .tag {
    display: inline-block; font-size: 0.68rem; font-weight: 800; padding: 2px 7px;
    border-radius: 6px; background: rgba(56, 189, 248, 0.18); color: var(--cyan); margin-right: 6px;
  }
  .mono { font-family: monospace; font-size: 0.75rem; color: var(--muted); }
  .toast {
    padding: 10px 12px; border-radius: 10px; margin-bottom: 12px; font-size: 0.84rem; font-weight: 600; display: none;
  }
  .toast.ok { display: block; background: rgba(16, 185, 129, 0.18); border: 1px solid var(--emerald); color: #a7f3d0; }
  .toast.err { display: block; background: rgba(244, 63, 94, 0.18); border: 1px solid var(--rose); color: #fecdd3; }
</style>
</head>
<body>
<div class="container">
  <div class="glass header">
    <div>
      <div class="title">SCVEP v0.1 — SOVEREIGN STUDIO</div>
      <div class="subtitle" id="authorId">Loading cryptographic identity...</div>
    </div>
    <div class="badge" id="activeEngineBadge">ACTIVE: OFFLINE</div>
  </div>

  <div id="toast" class="toast"></div>

  <div class="tabs">
    <button class="tab-btn active" onclick="switchTab('ask', this)">Ask AI</button>
    <button class="tab-btn" onclick="switchTab('vault', this)">Vault</button>
    <button class="tab-btn" onclick="switchTab('masks', this)">Masks</button>
    <button class="tab-btn" onclick="switchTab('audit', this)">Receipts</button>
  </div>

  <!-- TAB 1: BLIND AI CONSOLE -->
  <div id="panel-ask" class="panel active">
    <div class="glass">
      <label>1. Select AI Compute Engine (Hot-Swappable)</label>
      <div class="row">
        <select id="engineSelect" onchange="switchEngine()">
          <option value="offline">offline (100% Local Phone Engine)</option>
          <option value="deepseek">deepseek (DeepSeek-V4.1-Flash API)</option>
          <option value="deepseek-pro">deepseek-pro (DeepSeek-V4-Pro Reasoning)</option>
          <option value="gemini">gemini (Google Gemini Flash API)</option>
          <option value="groq">groq (Llama-3.3-70B API)</option>
          <option value="openai">openai (GPT-4o-mini API)</option>
        </select>
      </div>

      <div id="apiKeyBox" style="display:none;">
        <label id="apiKeyLabel">API Key (Kept in Volatile RAM Only — Never Saved to Disk)</label>
        <div class="row">
          <input type="password" id="apiKeyInput" placeholder="Paste your API key here (e.g. sk-...)" />
          <button class="btn btn-emerald" style="max-width:120px; margin-bottom:10px;" onclick="saveApiKey()">Connect</button>
        </div>
      </div>

      <label>2. Ask Anything (Your Real Names & Secrets Stay Masked Outbound)</label>
      <textarea id="promptInput" rows="3" placeholder="Example: How can Ayo improve VendorDesk for Adeeja's Dry Cleaning Hub?"></textarea>
      <button class="btn btn-primary" id="sendBtn" onclick="sendPrompt()">Send Through Context Firewall</button>
    </div>

    <div id="xrayResults" style="display:none;">
      <div class="glass xray-box xray-outbound">
        <h4>1. Outbound Airlock — What the AI Server Actually Saw</h4>
        <div id="outboundText"></div>
      </div>
      <div class="glass xray-box xray-private">
        <h4>2. Private Re-Hydrated Response — Restored Locally on Your Phone</h4>
        <div id="hydratedText"></div>
      </div>
      <div class="glass xray-box xray-receipt">
        <div id="receiptText"></div>
      </div>
    </div>
  </div>

  <!-- TAB 2: SOVEREIGN MEMORY VAULT -->
  <div id="panel-vault" class="panel">
    <div class="glass">
      <label>Commit New Encrypted Memory Atom</label>
      <div class="row">
        <select id="atomType" style="max-width:145px;">
          <option value="fact">FACT</option>
          <option value="preference">PREFERENCE</option>
          <option value="constraint">CONSTRAINT</option>
          <option value="skill">SKILL</option>
        </select>
        <input type="text" id="atomContent" placeholder="e.g. Ayo builds VendorDesk in Python" />
      </div>
      <button class="btn btn-emerald" onclick="addAtom()">Encrypt & Sign Into Merkle-DAG</button>
    </div>
    <div class="glass">
      <label>Verified Sovereign Memories (<span id="atomCount">0</span>)</label>
      <div id="atomsList"></div>
    </div>
  </div>

  <!-- TAB 3: PRIVACY MASKS -->
  <div id="panel-masks" class="panel">
    <div class="glass">
      <label>Register Secret Entity (Auto-Replaced With HMAC Tokens Before AI Calls)</label>
      <div class="row">
        <select id="maskCat" style="max-width:135px;">
          <option value="PERSON">PERSON</option>
          <option value="ORG">ORG</option>
          <option value="PRODUCT">PRODUCT</option>
          <option value="LOC">LOC</option>
          <option value="ACCOUNT">ACCOUNT</option>
        </select>
        <input type="text" id="maskVal" placeholder="Exact word/name to hide" />
      </div>
      <button class="btn btn-primary" onclick="addMask()">Lock Into Context Firewall</button>
    </div>
    <div class="glass">
      <label>Active Entity Masks (<span id="maskCount">0</span>)</label>
      <div id="masksList"></div>
    </div>
  </div>

  <!-- TAB 4: VERIFIABLE EXECUTION LEDGER -->
  <div id="panel-audit" class="panel">
    <div class="glass">
      <button class="btn btn-emerald" onclick="runAudit()">Verify Entire Merkle-DAG & Receipt Chain</button>
    </div>
    <div class="glass">
      <label>Signed Execution Receipts (<span id="receiptCount">0</span>)</label>
      <div id="receiptsList"></div>
    </div>
  </div>
</div>

<script>
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showToast(msg, isError = false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.className = "toast " + (isError ? "err" : "ok");
  setTimeout(() => { el.className = "toast"; }, 5000);
}

function switchTab(name, btn) {
  document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
  document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
  document.getElementById("panel-" + name).classList.add("active");
  btn.classList.add("active");
  loadState();
}

async function apiPost(path, payload) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  return await res.json();
}

async function loadState() {
  const res = await fetch("/api/state");
  const data = await res.json();
  document.getElementById("authorId").textContent = "ID: " + data.public_id.slice(0, 34) + "...";
  document.getElementById("activeEngineBadge").textContent = "ACTIVE: " + data.active_engine.toUpperCase();
  document.getElementById("engineSelect").value = data.active_engine;
  toggleKeyBox(data.active_engine);

  document.getElementById("atomCount").textContent = data.atoms.length;
  document.getElementById("atomsList").innerHTML = data.atoms.length
    ? data.atoms.map(a => `
        <div class="item-card">
          <div>
            <span class="tag">${escapeHtml(a.atom_type)}</span>
            <span>${escapeHtml(a.content)}</span>
            <div class="mono">CID: ${escapeHtml(a.cid.slice(0, 18))}...</div>
          </div>
          <button class="btn btn-danger" onclick="revertAtom('${escapeHtml(a.cid)}')">Revert</button>
        </div>
      `).join("")
    : "<div class='mono'>No memories stored yet. Add one above!</div>";

  const maskEntries = Object.entries(data.masks);
  document.getElementById("maskCount").textContent = maskEntries.length;
  document.getElementById("masksList").innerHTML = maskEntries.length
    ? maskEntries.map(([val, cat]) => `
        <div class="item-card">
          <div><span class="tag">${escapeHtml(cat)}</span><strong>${escapeHtml(val)}</strong></div>
          <span class="mono">MASKED</span>
        </div>
      `).join("")
    : "<div class='mono'>No masks registered yet. Add your name, business, or product!</div>";

  document.getElementById("receiptCount").textContent = data.receipts.length;
  document.getElementById("receiptsList").innerHTML = data.receipts.length
    ? data.receipts.map(r => `
        <div class="item-card">
          <div>
            <span class="tag">#${r.sequence}</span><strong>${escapeHtml(r.model_endpoint)}</strong>
            <div class="mono">${escapeHtml(r.timestamp_utc)} | Hash: ${escapeHtml(r.receipt_hash.slice(0, 20))}...</div>
          </div>
        </div>
      `).join("")
    : "<div class='mono'>No execution receipts recorded yet.</div>";
}

function toggleKeyBox(engine) {
  const box = document.getElementById("apiKeyBox");
  const label = document.getElementById("apiKeyLabel");
  if (engine === "offline" || engine === "ollama") {
    box.style.display = "none";
  } else {
    box.style.display = "block";
    label.textContent = "Enter " + engine.toUpperCase() + " API Key (RAM Only — Never Saved to Disk)";
  }
}

async function switchEngine() {
  const eng = document.getElementById("engineSelect").value;
  toggleKeyBox(eng);
  const data = await apiPost("/api/use", { engine: eng });
  if (data.ok) {
    showToast("Switched engine to " + eng.toUpperCase());
    loadState();
  } else {
    showToast(data.error, true);
  }
}

async function saveApiKey() {
  const eng = document.getElementById("engineSelect").value;
  const key = document.getElementById("apiKeyInput").value.trim();
  if (!key) return showToast("Paste your API key first.", true);
  const data = await apiPost("/api/configure", { engine: eng, api_key: key });
  if (data.ok) {
    document.getElementById("apiKeyInput").value = "";
    showToast(data.message);
    loadState();
  } else {
    showToast(data.error, true);
  }
}

async function sendPrompt() {
  const prompt = document.getElementById("promptInput").value.trim();
  if (!prompt) return showToast("Type a question first.", true);
  const btn = document.getElementById("sendBtn");
  btn.disabled = true;
  btn.textContent = "Encrypting Slice & Querying AI...";

  try {
    const data = await apiPost("/api/ask", { query: prompt });
    if (!data.ok) {
      showToast(data.error, true);
      return;
    }
    document.getElementById("xrayResults").style.display = "block";
    const sliceLines = data.slice_atoms.map(a => `• [${a.atom_type}] ${a.projected_text}`).join("\n");
    document.getElementById("outboundText").textContent =
      "Sanitized Prompt Sent:\n" + data.redacted_prompt +
      "\n\nMinimal Memory Atoms Disclosed (" + data.slice_atoms.length + "):\n" +
      (sliceLines || "(None needed for this query)");
    document.getElementById("hydratedText").textContent = data.final_output;
    document.getElementById("receiptText").textContent =
      "VERIFIABLE RECEIPT #" + data.receipt.sequence +
      " | Engine: " + data.receipt.model_endpoint +
      "\nReceipt Hash: " + data.receipt.receipt_hash +
      "\nSignature   : " + data.receipt.user_signature.slice(0, 44) + "...";
    loadState();
  } finally {
    btn.disabled = false;
    btn.textContent = "Send Through Context Firewall";
  }
}

async function addAtom() {
  const atom_type = document.getElementById("atomType").value;
  const content = document.getElementById("atomContent").value.trim();
  if (!content) return showToast("Enter memory text first.", true);
  const data = await apiPost("/api/add_atom", { atom_type, content });
  if (data.ok) {
    document.getElementById("atomContent").value = "";
    showToast("Encrypted & signed atom committed!");
    loadState();
  } else {
    showToast(data.error, true);
  }
}

async function revertAtom(cid) {
  const data = await apiPost("/api/revert", { cid });
  if (data.ok) {
    showToast("Atom reverted via cryptographic tombstone!");
    loadState();
  } else {
    showToast(data.error, true);
  }
}

async function addMask() {
  const category = document.getElementById("maskCat").value;
  const secret = document.getElementById("maskVal").value.trim();
  if (!secret) return showToast("Enter the exact text/name to mask.", true);
  const data = await apiPost("/api/add_mask", { category, secret });
  if (data.ok) {
    document.getElementById("maskVal").value = "";
    showToast("Privacy mask locked into firewall!");
    loadState();
  } else {
    showToast(data.error, true);
  }
}

async function runAudit() {
  const res = await fetch("/api/audit");
  const data = await res.json();
  if (data.ok) {
    showToast(data.message);
  } else {
    showToast(data.error, true);
  }
}

loadState();
</script>
</body>
</html>
"""


class SCVEPStudioHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Keep Pydroid 3 console clean
        pass

    def _send_json(self, payload: dict, status: int = 200) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self) -> None:
        if self.path == "/":
            raw = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if self.path == "/api/state":
            with VAULT_LOCK:
                atoms = [
                    a for a in firewall._collect_verified_atoms("main")
                    if a["atom_type"] != "entity_map"
                ]
                rows = vault.conn.execute(
                    """
                    SELECT sequence, receipt_hash, model_endpoint, timestamp_utc
                    FROM receipts ORDER BY sequence DESC LIMIT 30
                    """
                ).fetchall()
                receipts = [
                    {
                        "sequence": r[0],
                        "receipt_hash": r[1],
                        "model_endpoint": r[2],
                        "timestamp_utc": r[3],
                    }
                    for r in rows
                ]
                self._send_json(
                    {
                        "public_id": vault.keys.public_id,
                        "active_engine": router.active_name,
                        "atoms": list(reversed(atoms)),
                        "masks": firewall.sensitive_entities,
                        "receipts": receipts,
                    }
                )
            return

        if self.path == "/api/audit":
            with VAULT_LOCK:
                try:
                    _, a_count = vault.verify_entire_dag("main")
                    _, r_count = vault.verify_ledger()
                    self._send_json(
                        {
                            "ok": True,
                            "message": f"AUDIT PASSED: {a_count} Merkle-DAG atoms & {r_count} receipts verified 100% intact!",
                        }
                    )
                except SecurityTamperError as err:
                    self._send_json({"ok": False, "error": str(err)}, status=400)
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        body = self._read_json()

        with VAULT_LOCK:
            if self.path == "/api/use":
                try:
                    adapter = router.switch_engine(body.get("engine", ""))
                    self._send_json({"ok": True, "engine": adapter.name})
                except KeyError as err:
                    self._send_json({"ok": False, "error": str(err)}, status=400)
                return

            if self.path == "/api/configure":
                eng = body.get("engine", "").strip().lower()
                api_key = body.get("api_key", "").strip()
                if not api_key:
                    self._send_json({"ok": False, "error": "API key cannot be empty."}, status=400)
                    return

                if eng == "deepseek":
                    router.register(
                        OpenAICompatibleAdapter(
                            name="deepseek",
                            api_key=api_key,
                            model="deepseek-flash",
                            base_url="https://api.deepseek.com/chat/completions",
                            timeout=45,
                        ),
                        set_active=True,
                    )
                elif eng == "deepseek-pro":
                    router.register(
                        OpenAICompatibleAdapter(
                            name="deepseek-pro",
                            api_key=api_key,
                            model="deepseek-v4-pro",
                            base_url="https://api.deepseek.com/chat/completions",
                            timeout=60,
                        ),
                        set_active=True,
                    )
                elif eng == "gemini":
                    router.register(
                        GeminiRESTAdapter(api_key=api_key, model="gemini-2.5-flash"),
                        set_active=True,
                    )
                elif eng == "groq":
                    router.register(
                        OpenAICompatibleAdapter(
                            name="groq",
                            api_key=api_key,
                            model="llama-3.3-70b-versatile",
                            base_url="https://api.groq.com/openai/v1/chat/completions",
                        ),
                        set_active=True,
                    )
                elif eng == "openai":
                    router.register(
                        OpenAICompatibleAdapter(
                            name="openai",
                            api_key=api_key,
                            model="gpt-4o-mini",
                        ),
                        set_active=True,
                    )
                else:
                    self._send_json({"ok": False, "error": f"Unsupported engine: {eng}"}, status=400)
                    return

                self._send_json(
                    {
                        "ok": True,
                        "message": f"Connected {eng.upper()}! API key held in RAM only.",
                    }
                )
                return

            if self.path == "/api/add_atom":
                atom_type = body.get("atom_type", "fact").lower()
                content = body.get("content", "").strip()
                if not content:
                    self._send_json({"ok": False, "error": "Content required."}, status=400)
                    return
                atom = vault.add_atom(content=content, atom_type=atom_type)
                self._send_json({"ok": True, "cid": atom["cid"]})
                return

            if self.path == "/api/revert":
                cid = body.get("cid", "").strip()
                if not cid:
                    self._send_json({"ok": False, "error": "CID required."}, status=400)
                    return
                vault.add_atom(
                    content=f"TOMBSTONE::{cid}::Reverted via SCVEP Visual Studio",
                    atom_type="tombstone",
                )
                self._send_json({"ok": True})
                return

            if self.path == "/api/add_mask":
                category = body.get("category", "PERSON").upper()
                secret = body.get("secret", "").strip()
                if not secret:
                    self._send_json({"ok": False, "error": "Secret text required."}, status=400)
                    return
                firewall.register_entity(secret, category=category, persist_in_vault=True)
                self._send_json({"ok": True})
                return

            if self.path == "/api/ask":
                query = body.get("query", "").strip()
                if not query:
                    self._send_json({"ok": False, "error": "Query required."}, status=400)
                    return
                adapter = router.active_adapter
                try:
                    result = firewall.execute_blind_inference(
                        query=query,
                        model_fn=adapter.infer,
                        model_endpoint=adapter.endpoint_id,
                    )
                    self._send_json(
                        {
                            "ok": True,
                            "redacted_prompt": result["redacted_prompt_sent"],
                            "slice_atoms": result["slice_sent"]["redacted_atoms"],
                            "final_output": result["final_output"],
                            "receipt": result["receipt"],
                        }
                    )
                except (
                    PrivacyLeakError,
                    SliceGrantError,
                    ModelBridgeError,
                    SecurityTamperError,
                ) as err:
                    self._send_json({"ok": False, "error": str(err)}, status=400)
                return

        self.send_response(404)
        self.end_headers()


if __name__ == "__main__":
    HOST = "127.0.0.1"
    PORT = 8080
    server = HTTPServer((HOST, PORT), SCVEPStudioHandler)
    url = f"http://{HOST}:{PORT}"

    print("==========================================================")
    print("  SCVEP v0.1 VISUAL STUDIO IS LIVE ON YOUR PHONE!")
    print(f"  Open your browser and visit: {url}")
    print("  (Press Ctrl+C or stop Pydroid 3 to lock & exit)")
    print("==========================================================")

    try:
        webbrowser.open(url)
    except Exception:
        pass

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down SCVEP Studio...")
    finally:
        vault.close()
