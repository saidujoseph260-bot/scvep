"""
SCVEP v0.1 - Sovereign Memory Vault & Verifiable Execution Ledger (vault_core.py)
Author: Joseph Ayomide Saidu (@saidujoseph260)

Implements:
- Layer 1: Encrypted, content-addressed Merkle-DAG Memory Vault (SQLite WAL)
- Layer 3: Append-only, hash-chained Verifiable Execution Ledger
- Full cryptographic audit & tamper-detection engine
"""

from datetime import datetime, timezone
import json
import os
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

from crypto_core import (
    KeyHierarchy,
    canonical_json,
    decrypt_payload,
    encrypt_payload,
    sha256_hex,
)


class SecurityTamperError(Exception):
    """Raised whenever a CID hash, digital signature, or ciphertext tag fails verification."""


class SovereignVault:
    """
    Local-first Sovereign Memory Vault & Verifiable Execution Ledger.
    Every memory atom is encrypted at rest and linked to its parent state via SHA-256.
    """

    def __init__(
        self,
        db_path: str = "scvep_vault.db",
        seed_path: str = "scvep_master.seed",
    ) -> None:
        self.db_path = db_path
        self.seed_path = seed_path

        # Load or initialize the 256-bit Master Root Seed
        if os.path.exists(seed_path):
            with open(seed_path, "rb") as f:
                seed = f.read()
        else:
            self.keys = KeyHierarchy()
            seed = self.keys.master_seed
            with open(seed_path, "wb") as f:
                f.write(seed)

        self.keys = KeyHierarchy(seed)

        # Initialize SQLite storage with Write-Ahead Logging (WAL)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self._init_schema()

    def _init_schema(self) -> None:
        with self.conn:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS atoms (
                    cid TEXT PRIMARY KEY,
                    atom_type TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    parents_json TEXT NOT NULL,
                    author_pubkey TEXT NOT NULL,
                    ciphertext_json TEXT NOT NULL,
                    signature TEXT NOT NULL
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS dag_heads (
                    branch TEXT PRIMARY KEY,
                    head_cid TEXT NOT NULL
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS receipts (
                    sequence INTEGER PRIMARY KEY,
                    prev_receipt_hash TEXT NOT NULL,
                    receipt_hash TEXT UNIQUE NOT NULL,
                    slice_id TEXT NOT NULL,
                    slice_merkle_root TEXT NOT NULL,
                    prompt_hash TEXT NOT NULL,
                    policy_hash TEXT NOT NULL,
                    model_endpoint TEXT NOT NULL,
                    output_hash TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    user_signature TEXT NOT NULL
                )
                """
            )

    def get_head(self, branch: str = "main") -> Optional[str]:
        row = self.conn.execute(
            "SELECT head_cid FROM dag_heads WHERE branch = ?", (branch,)
        ).fetchone()
        return row[0] if row else None

    def add_atom(
        self,
        content: str,
        atom_type: str = "fact",
        branch: str = "main",
        parents: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Encrypts a new memory atom, links it to the current Merkle-DAG head,
        computes its content-addressed CID, signs it, and commits it to SQLite.
        """
        if parents is None:
            current_head = self.get_head(branch)
            parents = [current_head] if current_head else []

        timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ciphertext_env = encrypt_payload(
            self.keys.k_vault,
            content.encode("utf-8"),
            aad=atom_type.encode("utf-8"),
        )

        unsigned_atom = {
            "schema": "scvep.atom.v1",
            "author_pubkey": self.keys.public_id,
            "timestamp_utc": timestamp_utc,
            "atom_type": atom_type,
            "parents": parents,
            "ciphertext": ciphertext_env,
        }

        cid = sha256_hex(canonical_json(unsigned_atom))
        signature = self.keys.sign(cid.encode("utf-8"))

        full_atom = {**unsigned_atom, "cid": cid, "signature": signature}

        with self.conn:
            self.conn.execute(
                """
                INSERT INTO atoms (
                    cid, atom_type, timestamp_utc, parents_json,
                    author_pubkey, ciphertext_json, signature
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cid,
                    atom_type,
                    timestamp_utc,
                    json.dumps(parents),
                    self.keys.public_id,
                    json.dumps(ciphertext_env),
                    signature,
                ),
            )
            self.conn.execute(
                """
                INSERT INTO dag_heads (branch, head_cid)
                VALUES (?, ?)
                ON CONFLICT(branch) DO UPDATE SET head_cid = excluded.head_cid
                """,
                (branch, cid),
            )

        return full_atom

    def read_atom(self, cid: str) -> Dict[str, Any]:
        """
        Retrieves an atom, verifies its CID hash, checks its digital signature,
        and authenticates + decrypts its payload. Raises SecurityTamperError on any anomaly.
        """
        row = self.conn.execute(
            """
            SELECT atom_type, timestamp_utc, parents_json,
                   author_pubkey, ciphertext_json, signature
            FROM atoms WHERE cid = ?
            """,
            (cid,),
        ).fetchone()

        if not row:
            raise KeyError(f"Memory Atom not found: {cid}")

        atom_type, timestamp_utc, parents_json, author_pubkey, ciphertext_json, signature = row
        parents = json.loads(parents_json)
        ciphertext_env = json.loads(ciphertext_json)

        # 1. Verify Content-Addressed Identity (CID)
        unsigned_atom = {
            "schema": "scvep.atom.v1",
            "author_pubkey": author_pubkey,
            "timestamp_utc": timestamp_utc,
            "atom_type": atom_type,
            "parents": parents,
            "ciphertext": ciphertext_env,
        }
        recomputed_cid = sha256_hex(canonical_json(unsigned_atom))
        if recomputed_cid != cid:
            raise SecurityTamperError(
                f"CID HASH MISMATCH on atom {cid[:12]}...! Stored data was altered."
            )

        # 2. Verify Author Signature
        if not self.keys.verify(cid.encode("utf-8"), signature, author_pubkey):
            raise SecurityTamperError(
                f"INVALID SIGNATURE on atom {cid[:12]}...! Forged or corrupted signature."
            )

        # 3. Decrypt & Verify AEAD Authentication Tag
        try:
            plaintext_bytes = decrypt_payload(
                self.keys.k_vault,
                ciphertext_env,
                aad=atom_type.encode("utf-8"),
            )
        except Exception as exc:
            raise SecurityTamperError(
                f"CIPHERTEXT TAMPER DETECTED on atom {cid[:12]}...: {exc}"
            ) from exc

        return {
            "cid": cid,
            "atom_type": atom_type,
            "timestamp_utc": timestamp_utc,
            "parents": parents,
            "content": plaintext_bytes.decode("utf-8"),
        }

    def verify_entire_dag(self, branch: str = "main") -> Tuple[bool, int]:
        """
        Walks backward from the branch head through every parent CID,
        cryptographically verifying the entire causal memory history.
        """
        head = self.get_head(branch)
        if not head:
            return True, 0

        visited = set()
        stack = [head]

        while stack:
            current_cid = stack.pop()
            if current_cid in visited:
                continue
            atom_data = self.read_atom(current_cid)
            visited.add(current_cid)
            for parent_cid in atom_data["parents"]:
                if parent_cid not in visited:
                    stack.append(parent_cid)

        return True, len(visited)

    def commit_receipt(
        self,
        slice_id: str,
        slice_merkle_root: str,
        prompt_redacted: str,
        policy_text: str,
        model_endpoint: str,
        output_redacted: str,
    ) -> Dict[str, Any]:
        """
        Appends a signed, hash-chained Verifiable Execution Receipt to the ledger.
        """
        last_row = self.conn.execute(
            "SELECT sequence, receipt_hash FROM receipts ORDER BY sequence DESC LIMIT 1"
        ).fetchone()

        sequence = (last_row[0] + 1) if last_row else 1
        prev_receipt_hash = last_row[1] if last_row else ("0" * 64)

        prompt_hash = sha256_hex(prompt_redacted.encode("utf-8"))
        policy_hash = sha256_hex(policy_text.encode("utf-8"))
        output_hash = sha256_hex(output_redacted.encode("utf-8"))
        timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        unsigned_receipt = {
            "schema": "scvep.receipt.v1",
            "sequence": sequence,
            "prev_receipt_hash": prev_receipt_hash,
            "slice_id": slice_id,
            "slice_merkle_root": slice_merkle_root,
            "prompt_hash": prompt_hash,
            "policy_hash": policy_hash,
            "model_endpoint": model_endpoint,
            "output_hash": output_hash,
            "timestamp_utc": timestamp_utc,
        }

        receipt_hash = sha256_hex(canonical_json(unsigned_receipt))
        user_signature = self.keys.sign(receipt_hash.encode("utf-8"))

        with self.conn:
            self.conn.execute(
                """
                INSERT INTO receipts (
                    sequence, prev_receipt_hash, receipt_hash, slice_id,
                    slice_merkle_root, prompt_hash, policy_hash,
                    model_endpoint, output_hash, timestamp_utc, user_signature
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sequence,
                    prev_receipt_hash,
                    receipt_hash,
                    slice_id,
                    slice_merkle_root,
                    prompt_hash,
                    policy_hash,
                    model_endpoint,
                    output_hash,
                    timestamp_utc,
                    user_signature,
                ),
            )

        return {
            **unsigned_receipt,
            "receipt_hash": receipt_hash,
            "user_signature": user_signature,
        }

    def verify_ledger(self) -> Tuple[bool, int]:
        """Audits every receipt in the Verifiable Execution Ledger from genesis to tip."""
        rows = self.conn.execute(
            """
            SELECT sequence, prev_receipt_hash, receipt_hash, slice_id,
                   slice_merkle_root, prompt_hash, policy_hash,
                   model_endpoint, output_hash, timestamp_utc, user_signature
            FROM receipts ORDER BY sequence ASC
            """
        ).fetchall()

        expected_prev = "0" * 64
        for row in rows:
            (
                seq,
                prev_hash,
                stored_hash,
                slice_id,
                slice_root,
                prompt_hash,
                policy_hash,
                endpoint,
                output_hash,
                ts,
                sig,
            ) = row

            if prev_hash != expected_prev:
                raise SecurityTamperError(
                    f"BROKEN LEDGER CHAIN at receipt #{seq}: prev_hash mismatch!"
                )

            reconstructed = {
                "schema": "scvep.receipt.v1",
                "sequence": seq,
                "prev_receipt_hash": prev_hash,
                "slice_id": slice_id,
                "slice_merkle_root": slice_root,
                "prompt_hash": prompt_hash,
                "policy_hash": policy_hash,
                "model_endpoint": endpoint,
                "output_hash": output_hash,
                "timestamp_utc": ts,
            }
            computed_hash = sha256_hex(canonical_json(reconstructed))
            if computed_hash != stored_hash:
                raise SecurityTamperError(
                    f"TAMPERED RECEIPT #{seq}: hash mismatch!"
                )

            if not self.keys.verify(
                stored_hash.encode("utf-8"), sig, self.keys.public_id
            ):
                raise SecurityTamperError(
                    f"INVALID SIGNATURE on receipt #{seq}!"
                )

            expected_prev = stored_hash

        return True, len(rows)

    def close(self) -> None:
        self.conn.close()


# =====================================================================
# SELF-TEST & LIVE TAMPER-ATTACK SIMULATION
# =====================================================================
if __name__ == "__main__":
    TEST_DB = "scvep_demo.db"
    TEST_SEED = "scvep_demo.seed"

    # Clean previous demo files so you can re-run anytime
    for path in (TEST_DB, TEST_DB + "-wal", TEST_DB + "-shm", TEST_SEED):
        if os.path.exists(path):
            os.remove(path)

    print("=== SCVEP v0.1 STAGE 2: CRYPTOGRAPHIC VAULT BOOT ===")
    vault = SovereignVault(db_path=TEST_DB, seed_path=TEST_SEED)
    print(f"Crypto Backend : {vault.keys.backend_mode}")
    print(f"Author PublicID: {vault.keys.public_id[:36]}...\n")

    # 1. Commit three chained Memory Atoms into the Merkle-DAG
    a1 = vault.add_atom(
        "User is building SCVEP, a sovereign AI memory protocol.",
        atom_type="fact",
    )
    a2 = vault.add_atom(
        "Prefer zero-dependency Python 3 architectures runnable on mobile.",
        atom_type="preference",
    )
    a3 = vault.add_atom(
        "Never leak unredacted personal identifiers to external LLM APIs.",
        atom_type="constraint",
    )
    print(f"[+] Committed 3 Encrypted Atoms. Current DAG Head: {a3['cid'][:16]}...")

    # 2. Verify and decrypt the entire Merkle-DAG
    ok, count = vault.verify_entire_dag()
    print(f"[+] Merkle-DAG Audit Passed: {count} signed atoms verified.")
    decrypted = vault.read_atom(a2["cid"])
    print(f"[+] Decrypted Atom #2: \"{decrypted['content']}\"\n")

    # 3. Record two Verifiable Execution Receipts
    r1 = vault.commit_receipt(
        slice_id="slc_001",
        slice_merkle_root=a3["cid"],
        prompt_redacted="Design a local memory vault for ENTITY_A1.",
        policy_text="STRICT_NO_PII_V1",
        model_endpoint="provider:stateless-llm",
        output_redacted="Use SQLite WAL with SHA-256 content addressing.",
    )
    r2 = vault.commit_receipt(
        slice_id="slc_002",
        slice_merkle_root=a3["cid"],
        prompt_redacted="Add tamper verification to ENTITY_A1 vault.",
        policy_text="STRICT_NO_PII_V1",
        model_endpoint="provider:local-edge-model",
        output_redacted="Recompute canonical JCS hash before decryption.",
    )
    ledger_ok, r_count = vault.verify_ledger()
    print(f"[+] Verifiable Execution Ledger Passed: {r_count} chained receipts verified.\n")

    # 4. SIMULATE A HACKER MODIFYING THE DATABASE DIRECTLY
    print("[!] SIMULATING ATTACK: Attacker modifies 1 byte in SQLite database...")
    raw_row = vault.conn.execute(
        "SELECT ciphertext_json FROM atoms WHERE cid = ?", (a2["cid"],)
    ).fetchone()[0]
    env = json.loads(raw_row)
    # Flip the first character of the encrypted base64 payload
    corrupted_char = "B" if env["data"][0] != "B" else "C"
    env["data"] = corrupted_char + env["data"][1:]
    vault.conn.execute(
        "UPDATE atoms SET ciphertext_json = ? WHERE cid = ?",
        (json.dumps(env), a2["cid"]),
    )
    vault.conn.commit()

    try:
        vault.verify_entire_dag()
        print("[X] ERROR: Tampering was not detected!")
    except SecurityTamperError as alert:
        print(f"[✓] ATTACK BLOCKED AUTOMATICALLY -> {alert}")

    vault.close()
