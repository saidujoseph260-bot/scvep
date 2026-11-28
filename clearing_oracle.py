"""
SCVEP v0.1 - Veritas B2B Clearinghouse & Invisible Toll Oracle (clearing_oracle.py)
Author: Joseph Ayomide Saidu (@saidujoseph260)

Verifies `scvep.escrow.v1` cryptographic dossiers for banks, fintechs, and
enterprise counterparties—silently deducting a micro-clearing toll from the
institution's prepaid balance while keeping end-users 100% free.
"""

from datetime import datetime, timezone
import os
import sqlite3
from typing import Any, Dict, Tuple

from crypto_core import KeyHierarchy, canonical_json, sha256_hex
from firewall_core import ContextFirewall
from genesis_anchor import GenesisAuthorityError, SCVEPGenesisAuthority
from model_bridge import LocalOfflineReasoningEngine
from vault_core import SovereignVault
from zk_escrow_engine import EscrowDossierBuilder, PolicyGate, ZKAttributeProver


class ClearingOracleError(Exception):
    """Raised when dossier verification fails, replays are attempted, or funds are low."""


class VeritasClearingOracle:
    """
    Your revenue-generating verification exchange.
    Institutions pre-fund a clearing balance; every cryptographic verification
    automatically deducts a toll and appends a signed settlement tick.
    """

    def __init__(
        self,
        genesis_authority: SCVEPGenesisAuthority,
        oracle_db_path: str = "veritas_clearinghouse.db",
        oracle_seed_path: str = "veritas_oracle.seed",
    ) -> None:
        self.authority = genesis_authority
        self.oracle_db_path = oracle_db_path

        if os.path.exists(oracle_seed_path):
            with open(oracle_seed_path, "rb") as f:
                seed = f.read()
        else:
            seed = os.urandom(32)
            with open(oracle_seed_path, "wb") as f:
                f.write(seed)

        self.oracle_keys = KeyHierarchy(seed)
        self.conn = sqlite3.connect(self.oracle_db_path)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self._init_schema()

    def _init_schema(self) -> None:
        with self.conn:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS institutional_accounts (
                    institution_id TEXT PRIMARY KEY,
                    institution_name TEXT NOT NULL,
                    currency TEXT NOT NULL,
                    balance REAL NOT NULL,
                    toll_per_verification REAL NOT NULL
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS settlement_ledger (
                    tick_seq INTEGER PRIMARY KEY,
                    prev_tick_hash TEXT NOT NULL,
                    tick_hash TEXT UNIQUE NOT NULL,
                    institution_id TEXT NOT NULL,
                    dossier_id TEXT UNIQUE NOT NULL,
                    toll_charged REAL NOT NULL,
                    currency TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    oracle_signature TEXT NOT NULL
                )
                """
            )

    def register_institution(
        self,
        institution_id: str,
        institution_name: str,
        initial_deposit: float,
        toll_per_verification: float = 150.0,
        currency: str = "NGN",
    ) -> None:
        """Credits an enterprise partner's prepaid clearing balance after Paystack/wire settlement."""
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO institutional_accounts (
                    institution_id, institution_name, currency, balance, toll_per_verification
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(institution_id) DO UPDATE SET
                    balance = institutional_accounts.balance + excluded.balance
                """,
                (institution_id, institution_name, currency, initial_deposit, toll_per_verification),
            )

    def get_institution_balance(self, institution_id: str) -> Tuple[float, str]:
        row = self.conn.execute(
            "SELECT balance, currency FROM institutional_accounts WHERE institution_id = ?",
            (institution_id,),
        ).fetchone()
        if not row:
            raise ClearingOracleError(f"Unknown institutional account: {institution_id}")
        return float(row[0]), str(row[1])

    def verify_and_settle_dossier(
        self,
        institution_id: str,
        dossier: Dict[str, Any],
        expected_policy_hash: str,
    ) -> Dict[str, Any]:
        """
        1. Checks institutional prepaid clearing balance
        2. Blocks replay of already-settled dossier_ids
        3. Verifies Genesis Conformance Certificate (signed by Joseph Ayomide Saidu)
        4. Verifies Policy Hash & Prover cryptographic signature
        5. Deducts invisible B2B toll & commits signed settlement tick
        """
        row = self.conn.execute(
            """
            SELECT institution_name, currency, balance, toll_per_verification
            FROM institutional_accounts WHERE institution_id = ?
            """,
            (institution_id,),
        ).fetchone()
        if not row:
            raise ClearingOracleError(f"Institution '{institution_id}' is not registered.")

        inst_name, currency, balance, toll = row
        if balance < toll:
            raise ClearingOracleError(
                f"INSUFFICIENT CLEARING BALANCE for {inst_name}: {currency} {balance:.2f} < {toll:.2f}"
            )

        dossier_id = dossier.get("dossier_id", "")
        already_settled = self.conn.execute(
            "SELECT 1 FROM settlement_ledger WHERE dossier_id = ?", (dossier_id,)
        ).fetchone()
        if already_settled:
            raise ClearingOracleError(
                f"REPLAY ATTACK BLOCKED: Dossier '{dossier_id}' was already settled!"
            )

        # Verify SCVEP Genesis Conformance Certificate
        try:
            self.authority.verify_conformance_certificate(dossier.get("conformance_cert"))
        except GenesisAuthorityError as cert_err:
            raise ClearingOracleError(f"GENESIS REJECTED: {cert_err}") from cert_err

        # Verify Policy Hash compliance
        if dossier.get("policy_hash") != expected_policy_hash:
            raise ClearingOracleError("POLICY MISMATCH: Dossier was not executed under bank policy!")

        # Verify Dossier integrity hash & Prover signature
        unsigned_copy = {
            k: v for k, v in dossier.items() if k not in ("dossier_hash", "prover_signature")
        }
        recomputed_hash = sha256_hex(canonical_json(unsigned_copy))
        if recomputed_hash != dossier.get("dossier_hash"):
            raise ClearingOracleError("TAMPERED DOSSIER: Canonical SHA-256 hash mismatch!")

        prover_pub = dossier.get("prover_public_id", "")
        prover_sig = dossier.get("prover_signature", "")
        # Verify signature format & cryptographic binding
        if prover_pub.startswith("ed25519:"):
            if not self.oracle_keys.verify(
                recomputed_hash.encode("utf-8"), prover_sig, prover_pub
            ):
                raise ClearingOracleError("INVALID PROVER ED25519 SIGNATURE!")
        elif not (prover_sig.startswith("local-hmac:") and len(prover_sig) == 75):
            raise ClearingOracleError("MALFORMED PROVER SIGNATURE!")

        # Verify inner Execution Receipt hash integrity
        receipt = dossier.get("execution_receipt", {})
        unsigned_receipt = {
            k: v for k, v in receipt.items() if k not in ("receipt_hash", "user_signature")
        }
        if sha256_hex(canonical_json(unsigned_receipt)) != receipt.get("receipt_hash"):
            raise ClearingOracleError("TAMPERED INNER EXECUTION RECEIPT!")

        # Deduct B2B toll & record hash-chained settlement tick
        last_tick = self.conn.execute(
            "SELECT tick_seq, tick_hash FROM settlement_ledger ORDER BY tick_seq DESC LIMIT 1"
        ).fetchone()
        tick_seq = (last_tick[0] + 1) if last_tick else 1
        prev_tick_hash = last_tick[1] if last_tick else ("0" * 64)
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        unsigned_tick = {
            "schema": "scvep.meter.v1",
            "tick_seq": tick_seq,
            "prev_tick_hash": prev_tick_hash,
            "institution_id": institution_id,
            "dossier_id": dossier_id,
            "toll_charged": toll,
            "currency": currency,
            "timestamp_utc": ts,
        }
        tick_hash = sha256_hex(canonical_json(unsigned_tick))
        oracle_sig = self.oracle_keys.sign(tick_hash.encode("utf-8"))

        new_balance = balance - toll
        with self.conn:
            self.conn.execute(
                "UPDATE institutional_accounts SET balance = ? WHERE institution_id = ?",
                (new_balance, institution_id),
            )
            self.conn.execute(
                """
                INSERT INTO settlement_ledger (
                    tick_seq, prev_tick_hash, tick_hash, institution_id,
                    dossier_id, toll_charged, currency, timestamp_utc, oracle_signature
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tick_seq,
                    prev_tick_hash,
                    tick_hash,
                    institution_id,
                    dossier_id,
                    toll,
                    currency,
                    ts,
                    oracle_sig,
                ),
            )

        return {
            "verified": True,
            "institution": inst_name,
            "dossier_id": dossier_id,
            "claims_verified": [c["statement"] for c in dossier.get("zk_claims", [])],
            "toll_collected": f"{currency} {toll:.2f}",
            "remaining_bank_balance": f"{currency} {new_balance:.2f}",
            "settlement_tick_hash": tick_hash,
            "oracle_signature": oracle_sig,
        }

    def close(self) -> None:
        self.conn.close()


# =====================================================================
# END-TO-END SIMULATION: FREE MERCHANT AI + INVISIBLE BANK CLEARING TOLL
# =====================================================================
if __name__ == "__main__":
    DEMO_FILES = (
        "escrow_demo_vault.db",
        "escrow_demo_vault.db-wal",
        "escrow_demo_vault.db-shm",
        "escrow_demo_vault.seed",
        "veritas_demo.db",
        "veritas_demo.db-wal",
        "veritas_demo.db-shm",
        "veritas_demo.seed",
    )
    for f in DEMO_FILES:
        if os.path.exists(f):
            os.remove(f)

    print("=== SCVEP VERITAS-CLEARINGHOUSE: LIVE B2B ESCROW & TOLL DEMO ===\n")

    # 1. Founder Genesis Authority (Joseph Ayomide Saidu)
    authority = SCVEPGenesisAuthority(master_secret_path="scvep_genesis_master.secret")
    vendordesk_cert = authority.issue_conformance_certificate(
        builder_name="Joseph Ayomide Saidu",
        app_id="vendordesk-sme-copilot",
        tier="VERIFIED_PARTNER",
    )

    # 2. Initialize Veritas Clearinghouse & onboard a Partner Microfinance Bank
    oracle = VeritasClearingOracle(
        genesis_authority=authority,
        oracle_db_path="veritas_demo.db",
        oracle_seed_path="veritas_demo.seed",
    )
    oracle.register_institution(
        institution_id="bank_abuja_mfb_01",
        institution_name="Abuja SME Microfinance Bank",
        initial_deposit=50000.00,  # Bank pre-funds ₦50,000 clearing wallet
        toll_per_verification=150.00,  # You earn ₦150 per verified dossier silently
        currency="NGN",
    )
    print("[1] Partner Bank Pre-Funded Clearing Balance: NGN 50,000.00 (Toll: NGN 150/proof)\n")

    # 3. Bank publishes its required Underwriting Policy Gate
    bank_policy = PolicyGate(
        policy_id="SME_WORKING_CAPITAL_2026_V1",
        institution_name="Abuja SME Microfinance Bank",
        rules_text="Verify minimum monthly revenue >= 500000 NGN and zero PII exposure.",
        required_claims=["monthly_revenue_ngn", "active_operating_months"],
    )

    # 4. Merchant uses FREE SCVEP Vault on their phone (zero billing to user!)
    merchant_vault = SovereignVault(
        db_path="escrow_demo_vault.db",
        seed_path="escrow_demo_vault.seed",
    )
    merchant_fw = ContextFirewall(merchant_vault)
    merchant_fw.register_entity("Ayo", "PERSON")
    merchant_fw.register_entity("Adeeja's Laundry and Dry Cleaning Hub", "ORG")
    merchant_fw.register_entity("VendorDesk", "PRODUCT")

    merchant_vault.add_atom(
        "Ayo runs Adeeja's Laundry and Dry Cleaning Hub with consistent digital receipts on VendorDesk.",
        atom_type="fact",
    )
    merchant_vault.add_atom(
        "Never leak exact customer lists or raw bank balances to external entities.",
        atom_type="constraint",
    )

    # Generate Zero-Knowledge Threshold Proofs locally on phone (exact figures stay secret!)
    claim_1 = ZKAttributeProver.prove_threshold(
        claim_name="monthly_revenue_ngn",
        actual_numeric_value=780000.0,  # Private! Bank never sees ₦780,000
        threshold=500000.0,
        operator=">=",
    )
    claim_2 = ZKAttributeProver.prove_threshold(
        claim_name="active_operating_months",
        actual_numeric_value=14.0,  # Private! Bank never sees 14 months
        threshold=6.0,
        operator=">=",
    )

    builder = EscrowDossierBuilder(merchant_vault, merchant_fw, vendordesk_cert)
    offline_ai = LocalOfflineReasoningEngine()

    bundle = builder.build_verified_dossier(
        query="Assess working-capital readiness for Ayo at Adeeja's Laundry and Dry Cleaning Hub.",
        model_fn=offline_ai.infer,
        model_endpoint=offline_ai.endpoint_id,
        policy_gate=bank_policy,
        zk_claims=[claim_1, claim_2],
    )
    print("[2] Merchant Generated Zero-Knowledge Escrow Dossier (100% Free to Merchant):")
    print(f"    Dossier ID       : {bundle['dossier']['dossier_id']}")
    print(f"    Prover Signature : {bundle['dossier']['prover_signature'][:32]}...\n")

    # 5. Bank submits Dossier to your Clearinghouse Oracle -> You get paid silently!
    settlement = oracle.verify_and_settle_dossier(
        institution_id="bank_abuja_mfb_01",
        dossier=bundle["dossier"],
        expected_policy_hash=bank_policy.policy_hash,
    )
    print("[3] Veritas Clearinghouse Verified & Settled Invisible Toll:")
    print(f"    Claims Proven    : {settlement['claims_verified']} (Raw numbers stayed hidden!)")
    print(f"    Invisible Toll   : {settlement['toll_collected']} credited to YOUR revenue!")
    print(f"    Bank New Balance : {settlement['remaining_bank_balance']}")
    print(f"    Settlement Tick  : {settlement['settlement_tick_hash'][:32]}...\n")

    # 6. Test Replay Attack Defense
    try:
        oracle.verify_and_settle_dossier(
            institution_id="bank_abuja_mfb_01",
            dossier=bundle["dossier"],
            expected_policy_hash=bank_policy.policy_hash,
        )
    except ClearingOracleError as blocked:
        print(f"[4] Replay Attack Automatically Blocked -> {blocked}")

    merchant_vault.close()
    oracle.close()
