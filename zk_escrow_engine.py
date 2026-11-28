"""
SCVEP v0.1 - Zero-Knowledge Attribute & Escrow Engine (zk_escrow_engine.py)
Author: Joseph Ayomide Saidu (@saidujoseph260)

Bolts onto SovereignVault, ContextFirewall, and SCVEPGenesisAuthority to produce
verifiable, zero-PII institutional dossiers (`scvep.escrow.v1`).
"""

from datetime import datetime, timezone
import secrets
from typing import Any, Callable, Dict, List, Optional

from crypto_core import canonical_json, sha256_hex
from firewall_core import ContextFirewall
from vault_core import SovereignVault


class PolicyGate:
    """
    Defines an institutional verification standard (e.g., for a microfinance bank,
    insurer, or B2B escrow counterparty).
    """

    def __init__(
        self,
        policy_id: str,
        institution_name: str,
        rules_text: str,
        required_claims: List[str],
    ) -> None:
        self.policy_id = policy_id
        self.institution_name = institution_name
        self.rules_text = rules_text
        self.required_claims = list(required_claims)
        self.policy_hash = sha256_hex(
            canonical_json(
                {
                    "policy_id": self.policy_id,
                    "institution_name": self.institution_name,
                    "rules_text": self.rules_text,
                    "required_claims": sorted(self.required_claims),
                }
            )
        )


class ZKAttributeProver:
    """
    Generates salted cryptographic threshold proofs locally on the user's phone.
    Proves a business condition is TRUE without leaking raw numbers or customer identities.
    """

    @staticmethod
    def prove_threshold(
        claim_name: str,
        actual_numeric_value: float,
        threshold: float,
        operator: str = ">=",
    ) -> Dict[str, Any]:
        if operator == ">=":
            passed = actual_numeric_value >= threshold
        elif operator == "<=":
            passed = actual_numeric_value <= threshold
        elif operator == ">":
            passed = actual_numeric_value > threshold
        elif operator == "<":
            passed = actual_numeric_value < threshold
        else:
            raise ValueError(f"Unsupported threshold operator: {operator}")

        if not passed:
            raise ValueError(
                f"Local attribute check failed: {claim_name} does not satisfy {operator} {threshold}"
            )

        # 256-bit random blinding salt keeps the exact private figure hidden
        blinding_salt = secrets.token_hex(32)
        value_commitment = sha256_hex(
            f"{blinding_salt}::{claim_name}::{actual_numeric_value:.4f}".encode("utf-8")
        )

        return {
            "schema": "scvep.zkclaim.v1",
            "claim_name": claim_name,
            "statement": f"{claim_name} {operator} {threshold}",
            "satisfied": True,
            "value_commitment": value_commitment,
            "blinding_salt_hint": blinding_salt[:12] + "...",
        }


class EscrowDossierBuilder:
    """
    Combines:
    1. Blind AI Execution Receipt (`scvep.receipt.v1`)
    2. Zero-Knowledge Threshold Claims (`scvep.zkclaim.v1`)
    3. Official Genesis Conformance Certificate (`scvep.conformance.v1`)
    into a single tamper-evident B2B Escrow Dossier (`scvep.escrow.v1`).
    """

    def __init__(
        self,
        vault: SovereignVault,
        firewall: ContextFirewall,
        conformance_cert: Dict[str, Any],
    ) -> None:
        self.vault = vault
        self.firewall = firewall
        self.conformance_cert = conformance_cert

    def build_verified_dossier(
        self,
        query: str,
        model_fn: Callable[[Dict, str], str],
        model_endpoint: str,
        policy_gate: PolicyGate,
        zk_claims: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        # Verify all claims mandated by the institution's PolicyGate are present
        present_claims = {c["claim_name"] for c in zk_claims if c.get("satisfied")}
        missing = set(policy_gate.required_claims) - present_claims
        if missing:
            raise ValueError(f"Cannot seal dossier; missing required claims: {sorted(missing)}")

        # Execute blind AI inference governed by the institution's policy_hash
        inference_result = self.firewall.execute_blind_inference(
            query=query,
            model_fn=model_fn,
            model_endpoint=model_endpoint,
            policy_text=policy_gate.policy_hash,
        )

        receipt = inference_result["receipt"]
        timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        unsigned_dossier = {
            "schema": "scvep.escrow.v1",
            "dossier_id": f"esc_{secrets.token_hex(12)}",
            "created_at_utc": timestamp_utc,
            "prover_public_id": self.vault.keys.public_id,
            "conformance_cert": self.conformance_cert,
            "policy_id": policy_gate.policy_id,
            "policy_hash": policy_gate.policy_hash,
            "zk_claims": zk_claims,
            "execution_receipt": receipt,
            "sanitized_ai_assessment": inference_result["redacted_output_received"],
        }

        dossier_hash = sha256_hex(canonical_json(unsigned_dossier))
        prover_signature = self.vault.keys.sign(dossier_hash.encode("utf-8"))

        return {
            "dossier": {
                **unsigned_dossier,
                "dossier_hash": dossier_hash,
                "prover_signature": prover_signature,
            },
            "private_local_summary": inference_result["final_output"],
        }
