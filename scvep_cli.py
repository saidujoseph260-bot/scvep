"""
SCVEP v0.1 - Interactive Sovereign Shell (scvep_cli.py)
Author: Joseph Ayomide Saidu (@saidujoseph260)

Your unified command-line control center for SCVEP v0.1:
- Store encrypted, signed Memory Atoms in your personal Merkle-DAG
- Register sensitive entities in your Context Firewall
- Query any AI engine blindly and watch local re-hydration happen live
- Revert outdated/corrupted memories via cryptographic tombstone commits
- Audit your entire cryptographic chain & export third-party verification proofs
"""

from datetime import datetime, timezone
import json
import os
from typing import Optional

from crypto_core import canonical_json, sha256_hex
from firewall_core import ContextFirewall, PrivacyLeakError, SliceGrantError
from model_bridge import (
    GeminiRESTAdapter,
    ModelBridgeError,
    ModelRouter,
    OpenAICompatibleAdapter,
)
from vault_core import SecurityTamperError, SovereignVault


BANNER = """
====================================================================
  SCVEP v0.1 — SOVEREIGN COGNITIVE & VERIFIABLE EXECUTION PROTOCOL
  "Own Your Brain. Rent the Compute. Prove Every Thought."
====================================================================
Type /help to see all commands, or type any question directly.
"""

HELP_TEXT = """
AVAILABLE SOVEREIGN COMMANDS:
  /add <type> <text>       Commit a signed, encrypted Memory Atom
                           Types: fact | preference | constraint | skill
                           Example: /add constraint Never expose client phone numbers

  /mask <cat> <secret>     Register a sensitive entity to auto-mask before AI calls
                           Categories: PERSON | ORG | LOC | PRODUCT | ACCOUNT
                           Example: /mask ORG Adeeja's Dry Cleaning Hub

  /ask <question>          Run 7-step Blind Inference on the active AI engine
                           (Or simply type your question without /ask)

  /engines                 List all registered AI compute engines
  /use <engine>            Hot-swap active AI engine (offline | gemini | openai | groq | ollama)
  /configure <eng> <key> [model]
                           Set an API key (and optional model) for gemini, openai, or groq

  /history                 Decrypt & inspect your verified Merkle-DAG memory atoms
  /revert <cid_prefix>     Cryptographically deprecate (tombstone) a memory atom
  /receipts                Inspect your hash-chained Verifiable Execution Ledger
  /audit                   Run a full cryptographic integrity check across DAG & Ledger
  /export_proof            Export a zero-leakage cryptographic audit proof JSON file
  /exit                    Safely close the Sovereign Vault
"""


class SCVEPShell:
    def __init__(
        self,
        db_path: str = "scvep_sovereign.db",
        seed_path: str = "scvep_sovereign.seed",
    ) -> None:
        self.vault = SovereignVault(db_path=db_path, seed_path=seed_path)
        self.firewall = ContextFirewall(self.vault)
        self.router = ModelRouter()

    def cmd_add(self, args: str) -> None:
        parts = args.strip().split(" ", 1)
        if len(parts) < 2:
            print("[!] Usage: /add <fact|preference|constraint|skill> <memory text>")
            return
        atom_type, content = parts[0].lower(), parts[1].strip()
        if atom_type not in ("fact", "preference", "constraint", "skill"):
            print("[!] Invalid type. Choose: fact, preference, constraint, or skill.")
            return
        atom = self.vault.add_atom(content=content, atom_type=atom_type)
        print(f"[✓] Committed [{atom_type.upper()}] -> CID: {atom['cid'][:16]}...")

    def cmd_mask(self, args: str) -> None:
        parts = args.strip().split(" ", 1)
        if len(parts) < 2:
            print("[!] Usage: /mask <PERSON|ORG|LOC|PRODUCT|ACCOUNT> <exact text>")
            return
        category, secret = parts[0].upper(), parts[1].strip()
        self.firewall.register_entity(secret, category=category, persist_in_vault=True)
        print(f"[✓] Firewall Mask Registered: [{category}] '{secret}' will never leave your phone.")

    def cmd_engines(self) -> None:
        print("\nREGISTERED COMPUTE ENGINES (Stateless Adapters):")
        for item in self.router.list_engines():
            marker = ">>>" if item["status"] == "ACTIVE" else "   "
            print(f"  {marker} {item['name']:<10} | {item['endpoint']:<34} | [{item['status']}]")
        print()

    def cmd_use(self, engine_name: str) -> None:
        if not engine_name.strip():
            print("[!] Usage: /use <offline|gemini|openai|groq|ollama>")
            return
        try:
            adapter = self.router.switch_engine(engine_name)
            print(f"[✓] Hot-Swapped Active Compute Engine -> {adapter.name} ({adapter.endpoint_id})")
            print("    Your encrypted Merkle-DAG brain and execution ledger carried over seamlessly.")
        except KeyError as err:
            print(f"[!] {err}")

    def cmd_configure(self, args: str) -> None:
        parts = args.strip().split()
        if len(parts) < 2:
            print("[!] Usage: /configure <gemini|openai|groq> <API_KEY> [optional_model_name]")
            return
        eng = parts[0].lower()
        api_key = parts[1]
        custom_model: Optional[str] = parts[2] if len(parts) >= 3 else None

        if eng == "gemini":
            model = custom_model or "gemini-2.5-flash"
            self.router.register(GeminiRESTAdapter(api_key=api_key, model=model), set_active=True)
            print(f"[✓] Configured & Activated Gemini ({model}). Key kept in volatile RAM only.")
        elif eng == "openai":
            model = custom_model or "gpt-4o-mini"
            self.router.register(
                OpenAICompatibleAdapter(name="openai", api_key=api_key, model=model),
                set_active=True,
            )
            print(f"[✓] Configured & Activated OpenAI ({model}). Key kept in volatile RAM only.")
        elif eng == "groq":
            model = custom_model or "llama-3.3-70b-versatile"
            self.router.register(
                OpenAICompatibleAdapter(
                    name="groq",
                    api_key=api_key,
                    model=model,
                    base_url="https://api.groq.com/openai/v1/chat/completions",
                ),
                set_active=True,
            )
            print(f"[✓] Configured & Activated Groq ({model}). Key kept in volatile RAM only.")
        else:
            print("[!] Supported configurable engines: gemini, openai, groq")

    def cmd_history(self) -> None:
        atoms = self.firewall._collect_verified_atoms("main")
        visible = [a for a in atoms if a["atom_type"] != "entity_map"]
        if not visible:
            print("[i] Your Sovereign Memory Vault has no active knowledge atoms yet.")
            return
        print(f"\nACTIVE SOVEREIGN MEMORY ATOMS ({len(visible)} verified):")
        for a in reversed(visible):
            print(f"  • CID: {a['cid'][:14]}... | [{a['atom_type'].upper()}] {a['content']}")
        print()

    def cmd_revert(self, cid_prefix: str) -> None:
        prefix = cid_prefix.strip().lower()
        if len(prefix) < 6:
            print("[!] Provide at least the first 6 characters of the CID to revert.")
            return
        atoms = self.firewall._collect_verified_atoms("main")
        matches = [a for a in atoms if a["cid"].startswith(prefix)]
        if not matches:
            print(f"[!] No active atom found matching prefix '{prefix}'.")
            return
        if len(matches) > 1:
            print(f"[!] Ambiguous prefix '{prefix}' matched multiple atoms. Provide more characters.")
            return

        target = matches[0]
        tombstone = self.vault.add_atom(
            content=f"TOMBSTONE::{target['cid']}::Reverted via SCVEP CLI",
            atom_type="tombstone",
        )
        print(f"[✓] Reverted Atom {target['cid'][:14]}... via Tombstone Commit {tombstone['cid'][:14]}...")
        print("    Causal Merkle-DAG history remains intact, and the reverted fact will never be sliced again.")

    def cmd_receipts(self) -> None:
        rows = self.vault.conn.execute(
            """
            SELECT sequence, receipt_hash, slice_id, model_endpoint, timestamp_utc
            FROM receipts ORDER BY sequence ASC
            """
        ).fetchall()
        if not rows:
            print("[i] No Verifiable Execution Receipts recorded yet.")
            return
        print(f"\nVERIFIABLE EXECUTION LEDGER ({len(rows)} signed receipts):")
        for seq, r_hash, slc_id, endpoint, ts in rows:
            print(f"  #{seq:<3} | {ts} | {endpoint:<32} | Hash: {r_hash[:16]}...")
        print()

    def cmd_audit(self) -> None:
        try:
            _, atom_count = self.vault.verify_entire_dag("main")
            _, receipt_count = self.vault.verify_ledger()
            print(
                f"[✓] FULL CRYPTOGRAPHIC AUDIT PASSED: "
                f"{atom_count} Merkle-DAG atoms & {receipt_count} chained receipts verified intact."
            )
        except SecurityTamperError as alert:
            print(f"[X] SECURITY ALERT: {alert}")

    def cmd_export_proof(self) -> None:
        """
        Exports a zero-leakage cryptographic proof bundle so an external auditor
        can verify receipt chain signatures and Merkle roots without seeing secrets.
        """
        rows = self.vault.conn.execute(
            """
            SELECT sequence, prev_receipt_hash, receipt_hash, slice_id,
                   slice_merkle_root, prompt_hash, policy_hash,
                   model_endpoint, output_hash, timestamp_utc, user_signature
            FROM receipts ORDER BY sequence ASC
            """
        ).fetchall()

        receipts_payload = [
            {
                "sequence": r[0],
                "prev_receipt_hash": r[1],
                "receipt_hash": r[2],
                "slice_id": r[3],
                "slice_merkle_root": r[4],
                "prompt_hash": r[5],
                "policy_hash": r[6],
                "model_endpoint": r[7],
                "output_hash": r[8],
                "timestamp_utc": r[9],
                "user_signature": r[10],
            }
            for r in rows
        ]

        proof_bundle = {
            "protocol": "SCVEP-v0.1-AuditProof",
            "exported_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "author_public_id": self.vault.keys.public_id,
            "dag_head_cid": self.vault.get_head("main"),
            "total_verified_receipts": len(receipts_payload),
            "receipt_chain": receipts_payload,
        }
        proof_bundle["bundle_digest"] = sha256_hex(canonical_json(proof_bundle))

        out_file = "scvep_audit_proof.json"
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump(proof_bundle, f, indent=2)
        print(f"[✓] Exported Zero-Knowledge Audit Proof -> {out_file}")
        print("    Contains hashes & signatures only—zero private memories or keys exposed.")

    def cmd_ask(self, query: str) -> None:
        if not query.strip():
            return
        adapter = self.router.active_adapter
        print(f"\n[~] Executing Blind Inference via [{adapter.name}] ({adapter.endpoint_id})...")

        try:
            result = self.firewall.execute_blind_inference(
                query=query,
                model_fn=adapter.infer,
                model_endpoint=adapter.endpoint_id,
            )
        except (PrivacyLeakError, SliceGrantError, ModelBridgeError, SecurityTamperError) as err:
            print(f"[!] Execution Halted: {err}\n")
            return

        print("\n--- OUTBOUND SANITIZED PACKET (What External AI Saw) ---")
        print(f"Redacted Prompt : {result['redacted_prompt_sent']}")
        print(f"Atoms Disclosed : {len(result['slice_sent']['redacted_atoms'])} minimal slice atom(s)")

        print("\n--- RE-HYDRATED SOVEREIGN RESPONSE (Private on Your Phone) ---")
        print(result["final_output"])

        receipt = result["receipt"]
        print("\n--- VERIFIABLE EXECUTION RECEIPT COMMITTED ---")
        print(
            f"Receipt #{receipt['sequence']} | Hash: {receipt['receipt_hash'][:20]}... | "
            f"Sig: {receipt['user_signature'][:24]}...\n"
        )

    def run(self) -> None:
        print(BANNER)
        print(f"Vault Database : {self.vault.db_path}")
        print(f"Crypto Mode    : {self.vault.keys.backend_mode}")
        print(f"Author ID      : {self.vault.keys.public_id[:36]}...")
        print(f"Active Engine  : {self.router.active_adapter.name} ({self.router.active_adapter.endpoint_id})\n")

        while True:
            try:
                raw = input("scvep> ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nClosing Sovereign Vault...")
                break

            if not raw:
                continue

            if raw in ("/exit", "/quit"):
                print("Sovereign Vault locked and closed safely.")
                break
            elif raw == "/help":
                print(HELP_TEXT)
            elif raw.startswith("/add "):
                self.cmd_add(raw[5:])
            elif raw.startswith("/mask "):
                self.cmd_mask(raw[6:])
            elif raw == "/engines":
                self.cmd_engines()
            elif raw.startswith("/use "):
                self.cmd_use(raw[5:])
            elif raw.startswith("/configure "):
                self.cmd_configure(raw[11:])
            elif raw == "/history":
                self.cmd_history()
            elif raw.startswith("/revert "):
                self.cmd_revert(raw[8:])
            elif raw == "/receipts":
                self.cmd_receipts()
            elif raw == "/audit":
                self.cmd_audit()
            elif raw == "/export_proof":
                self.cmd_export_proof()
            elif raw.startswith("/ask "):
                self.cmd_ask(raw[5:])
            else:
                self.cmd_ask(raw)

        self.vault.close()


if __name__ == "__main__":
    shell = SCVEPShell()
    shell.run()
