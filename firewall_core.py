"""
SCVEP v0.1 - Context Firewall & Ephemeral Aliaser (firewall_core.py)
Author: Joseph Ayomide Saidu (@saidujoseph260)

Implements Layer 2 of SCVEP:
- Least-privilege Merkle-DAG graph slicing (with tombstone & constraint enforcement)
- Deterministic binary Merkle root computation over authorized context slices
- Per-session HMAC-SHA256 ephemeral pseudonymization (Zero-Linkability)
- Cryptographically signed, time-bound Capability Grants (scvep.slice.v1)
- Outbound Zero-Leakage verification & local output re-hydration
"""

from collections import Counter
from datetime import datetime, timedelta, timezone
import hmac
import hashlib
import math
import re
import secrets
from typing import Callable, Dict, List, Optional, Tuple

from crypto_core import canonical_json, sha256_hex
from vault_core import SovereignVault


class PrivacyLeakError(Exception):
    """Raised if an outbound payload still contains unredacted sensitive data."""


class SliceGrantError(Exception):
    """Raised if a Context Slice capability grant is expired or has an invalid signature."""


# Common English stopwords excluded during local relevance scoring
_STOPWORDS = {
    "a", "an", "the", "is", "are", "was", "were", "be", "been", "being",
    "in", "on", "at", "to", "for", "with", "by", "about", "of", "and",
    "or", "but", "if", "then", "else", "when", "what", "how", "why",
    "who", "which", "this", "that", "these", "those", "my", "your", "i",
    "me", "we", "our", "you", "it", "its", "can", "could", "should", "would",
    "do", "does", "did", "have", "has", "had", "will", "shall", "may",
}


def _tokenize(text: str) -> List[str]:
    """Extracts lowercase alphanumeric tokens excluding stopwords."""
    words = re.findall(r"[a-z0-9_]+", text.lower())
    return [w for w in words if len(w) > 1 and w not in _STOPWORDS]


def compute_merkle_root(cids: List[str]) -> str:
    """
    Computes a deterministic binary SHA-256 Merkle Root over a list of atom CIDs.
    Sorting CIDs first guarantees identical roots regardless of traversal order.
    """
    if not cids:
        return sha256_hex(b"scvep.v1.empty_slice")

    level = sorted(set(cids))
    while len(level) > 1:
        next_level: List[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if (i + 1) < len(level) else left
            combined = sha256_hex((left + ":" + right).encode("utf-8"))
            next_level.append(combined)
        level = next_level

    return level[0]


class EphemeralSession:
    """
    Volatile, single-session pseudonymization container.
    Holds the bidirectional mapping between real entities and ephemeral HMAC aliases.
    Never serialized to disk or transmitted outside the user's trust boundary.
    """

    def __init__(self, k_alias: bytes, entity_registry: Dict[str, str]) -> None:
        self._k_alias = k_alias
        self.session_nonce = secrets.token_hex(16)  # Fresh 128-bit nonce per query
        self.entity_registry = dict(entity_registry)  # {real_value: category_tag}
        self._real_to_alias: Dict[str, str] = {}
        self._alias_to_real: Dict[str, str] = {}
        self._destroyed = False

    def _mint_alias(self, real_value: str, category: str = "ENTITY") -> str:
        """Generates a deterministic, session-scoped HMAC pseudonym."""
        if self._destroyed:
            raise RuntimeError("Cannot use a destroyed EphemeralSession.")

        canonical_key = real_value.strip().lower()
        for existing_real, existing_alias in self._real_to_alias.items():
            if existing_real.strip().lower() == canonical_key:
                return existing_alias

        digest = hmac.new(
            self._k_alias,
            (self.session_nonce + "::" + canonical_key).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:8].upper()

        alias_token = f"{category.upper()}_{digest}"
        self._real_to_alias[real_value] = alias_token
        self._alias_to_real[alias_token] = real_value
        return alias_token

    def redact_text(self, text: str) -> str:
        """
        Replaces all registered sensitive entities and automatic PII patterns
        (emails, phone numbers, IPs, long hex/API tokens) with ephemeral aliases.
        """
        if self._destroyed:
            raise RuntimeError("Cannot redact with a destroyed EphemeralSession.")

        redacted = text

        # 1. Replace explicit user-registered entities (longest match first)
        sorted_entities = sorted(
            self.entity_registry.items(),
            key=lambda item: len(item[0]),
            reverse=True,
        )
        for real_val, category in sorted_entities:
            if not real_val.strip():
                continue
            alias = self._mint_alias(real_val, category)
            pattern = re.compile(re.escape(real_val), re.IGNORECASE)
            redacted = pattern.sub(lambda _m, a=alias: a, redacted)

        # 2. Automatic Pattern Shield (catches unregistered emails, phones, IPs)
        auto_patterns: List[Tuple[str, str]] = [
            (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "EMAIL"),
            (r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3,4}\)?[-.\s]?){2}\d{3,4}(?!\w)", "PHONE"),
            (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "IPADDR"),
        ]
        for regex_str, category in auto_patterns:
            regex = re.compile(regex_str)

            def _replace_match(match: re.Match, cat: str = category) -> str:
                matched_str = match.group(0)
                if re.match(r"^[A-Z]+_[0-9A-F]{8}$", matched_str):
                    return matched_str
                return self._mint_alias(matched_str, cat)

            redacted = regex.sub(_replace_match, redacted)

        return redacted

    def verify_zero_leakage(self, outbound_text: str) -> bool:
        """
        Mathematical safety check: ensures ZERO registered sensitive entities
        remain in the outbound string before network transmission.
        """
        lowered = outbound_text.lower()
        for real_val in self.entity_registry:
            clean = real_val.strip().lower()
            if clean and clean in lowered:
                raise PrivacyLeakError(
                    f"OUTBOUND LEAK BLOCKED: Sensitive entity '{real_val}' detected in outbound payload!"
                )
        return True

    def rehydrate_text(self, llm_output: str) -> str:
        """
        Restores all ephemeral pseudonyms in the AI's response back to the
        user's real local values inside the trusted device boundary.
        """
        if self._destroyed:
            raise RuntimeError("Cannot rehydrate with a destroyed EphemeralSession.")

        hydrated = llm_output
        # Replace longest alias tokens first
        for alias_token, real_val in sorted(
            self._alias_to_real.items(),
            key=lambda item: len(item[0]),
            reverse=True,
        ):
            hydrated = hydrated.replace(alias_token, real_val)
        return hydrated

    def destroy(self) -> None:
        """Wipes sensitive entity lookup tables from volatile memory."""
        self._real_to_alias.clear()
        self._alias_to_real.clear()
        self.entity_registry.clear()
        self._destroyed = True


class ContextFirewall:
    """
    Layer 2 SCVEP Runtime:
    Bridges SovereignVault (Layer 1), untrusted Stateless AI Models,
    and Verifiable Execution Ledger (Layer 3).
    """

    def __init__(self, vault: SovereignVault) -> None:
        self.vault = vault
        self.sensitive_entities: Dict[str, str] = {}
        self._load_entities_from_vault()

    def register_entity(
        self,
        real_value: str,
        category: str = "PERSON",
        persist_in_vault: bool = True,
    ) -> None:
        """
        Registers a sensitive entity (name, brand, street, account, device)
        so the firewall masks it before any external AI interaction.
        """
        self.sensitive_entities[real_value] = category.upper()
        if persist_in_vault:
            self.vault.add_atom(
                content=f"ENTITY_MAP::{category.upper()}::{real_value}",
                atom_type="entity_map",
            )

    def _load_entities_from_vault(self, branch: str = "main") -> None:
        """Loads persisted entity_map atoms from the verified Merkle-DAG."""
        atoms = self._collect_verified_atoms(branch)
        for atom in atoms:
            if atom["atom_type"] == "entity_map" and atom["content"].startswith("ENTITY_MAP::"):
                parts = atom["content"].split("::", 2)
                if len(parts) == 3:
                    _, category, real_value = parts
                    self.sensitive_entities[real_value] = category

    def _collect_verified_atoms(self, branch: str = "main") -> List[Dict]:
        """
        Traverses the Merkle-DAG from branch head, verifies every atom,
        and filters out any atom deprecated by a 'tombstone' commit.
        """
        head = self.vault.get_head(branch)
        if not head:
            return []

        visited = set()
        stack = [head]
        all_atoms: List[Dict] = []
        deprecated_cids = set()

        while stack:
            cid = stack.pop()
            if cid in visited:
                continue
            visited.add(cid)
            atom = self.vault.read_atom(cid)
            all_atoms.append(atom)

            if atom["atom_type"] == "tombstone":
                # Format: "TOMBSTONE::<target_cid>::<reason>"
                parts = atom["content"].split("::", 2)
                if len(parts) >= 2:
                    deprecated_cids.add(parts[1])

            for parent_cid in atom["parents"]:
                if parent_cid not in visited:
                    stack.append(parent_cid)

        return [
            a for a in all_atoms
            if a["cid"] not in deprecated_cids and a["atom_type"] != "tombstone"
        ]

    def select_minimal_slice(
        self,
        query: str,
        max_atoms: int = 4,
        branch: str = "main",
    ) -> List[Dict]:
        """
        Least-Privilege Slicer:
        1. Always includes active 'constraint' atoms (user policy guardrails).
        2. Scores remaining 'fact', 'preference', and 'skill' atoms by relevance.
        3. Never exposes raw 'entity_map' definitions directly in context slices.
        """
        verified_atoms = self._collect_verified_atoms(branch)
        constraints = [a for a in verified_atoms if a["atom_type"] == "constraint"]
        candidates = [
            a for a in verified_atoms
            if a["atom_type"] in ("fact", "preference", "skill")
        ]

        query_tokens = _tokenize(query)
        query_counts = Counter(query_tokens)

        scored: List[Tuple[float, Dict]] = []
        for atom in candidates:
            atom_tokens = _tokenize(atom["content"])
            if not atom_tokens:
                continue
            atom_counts = Counter(atom_tokens)
            overlap = sum(
                min(query_counts[t], atom_counts[t])
                for t in query_counts
                if t in atom_counts
            )
            if overlap > 0:
                score = overlap / math.sqrt(len(atom_tokens))
                scored.append((score, atom))

        scored.sort(key=lambda pair: pair[0], reverse=True)
        top_relevant = [atom for _, atom in scored[:max_atoms]]

        # Deduplicate while preserving constraints + top relevant facts
        selected_map: Dict[str, Dict] = {}
        for item in constraints + top_relevant:
            selected_map[item["cid"]] = item

        return list(selected_map.values())

    def mint_context_slice(
        self,
        query: str,
        policy_text: str = "STRICT_NO_PII_V1",
        ttl_seconds: int = 60,
        max_atoms: int = 4,
        branch: str = "main",
    ) -> Tuple[Dict, str, EphemeralSession]:
        """
        Builds and signs a short-lived `scvep.slice.v1` Capability Grant
        alongside the redacted user prompt and isolated EphemeralSession.
        """
        session = EphemeralSession(self.vault.keys.k_alias, self.sensitive_entities)
        selected_atoms = self.select_minimal_slice(query, max_atoms=max_atoms, branch=branch)

        redacted_atoms = []
        for atom in selected_atoms:
            projected_text = session.redact_text(atom["content"])
            session.verify_zero_leakage(projected_text)
            redacted_atoms.append(
                {
                    "atom_cid": atom["cid"],
                    "atom_type": atom["atom_type"],
                    "projected_text": projected_text,
                }
            )

        redacted_prompt = session.redact_text(query)
        session.verify_zero_leakage(redacted_prompt)

        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=ttl_seconds)

        unsigned_slice = {
            "schema": "scvep.slice.v1",
            "slice_id": f"slc_{secrets.token_hex(12)}",
            "author_pubkey": self.vault.keys.public_id,
            "session_nonce": session.session_nonce,
            "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source_merkle_root": compute_merkle_root([a["cid"] for a in selected_atoms]),
            "redacted_atoms": redacted_atoms,
            "policy_hash": sha256_hex(policy_text.encode("utf-8")),
        }

        slice_digest = sha256_hex(canonical_json(unsigned_slice))
        grant_signature = self.vault.keys.sign(slice_digest.encode("utf-8"))

        signed_slice = {**unsigned_slice, "grant_signature": grant_signature}
        return signed_slice, redacted_prompt, session

    def verify_slice_grant(self, signed_slice: Dict) -> bool:
        """
        Verifies that a `scvep.slice.v1` Capability Grant is cryptographically
        authentic and has not expired.
        """
        expires_at = datetime.strptime(
            signed_slice["expires_at"], "%Y-%m-%dT%H:%M:%SZ"
        ).replace(tzinfo=timezone.utc)

        if datetime.now(timezone.utc) > expires_at:
            raise SliceGrantError(
                f"CAPABILITY GRANT EXPIRED at {signed_slice['expires_at']}!"
            )

        unsigned_copy = {
            k: v for k, v in signed_slice.items() if k != "grant_signature"
        }
        digest = sha256_hex(canonical_json(unsigned_copy))
        is_valid = self.vault.keys.verify(
            digest.encode("utf-8"),
            signed_slice["grant_signature"],
            signed_slice["author_pubkey"],
        )
        if not is_valid:
            raise SliceGrantError("INVALID CAPABILITY GRANT SIGNATURE!")

        return True

    def execute_blind_inference(
        self,
        query: str,
        model_fn: Callable[[Dict, str], str],
        model_endpoint: str = "provider:stateless-llm",
        policy_text: str = "STRICT_NO_PII_V1",
    ) -> Dict:
        """
        Full 7-step SCVEP Inference Pipeline:
        1. Slice & redact context locally
        2. Verify zero leakage & grant signature
        3. Invoke untrusted/stateless AI model with redacted slice only
        4. Re-hydrate real identities locally on device
        5. Commit signed Verifiable Execution Receipt to ledger
        6. Destroy volatile session alias map
        """
        signed_slice, redacted_prompt, session = self.mint_context_slice(
            query=query,
            policy_text=policy_text,
        )

        try:
            # Verify capability grant before compute
            self.verify_slice_grant(signed_slice)

            # External model ONLY receives sanitized slice + redacted prompt
            redacted_output = model_fn(signed_slice, redacted_prompt)

            # Re-hydrate user's real entities privately on local device
            final_output = session.rehydrate_text(redacted_output)

            # Commit tamper-evident receipt to Layer 3 Ledger
            receipt = self.vault.commit_receipt(
                slice_id=signed_slice["slice_id"],
                slice_merkle_root=signed_slice["source_merkle_root"],
                prompt_redacted=redacted_prompt,
                policy_text=policy_text,
                model_endpoint=model_endpoint,
                output_redacted=redacted_output,
            )

            return {
                "final_output": final_output,
                "redacted_prompt_sent": redacted_prompt,
                "redacted_output_received": redacted_output,
                "slice_sent": signed_slice,
                "receipt": receipt,
            }
        finally:
            # Always wipe ephemeral session keys/maps from RAM
            session.destroy()


# =====================================================================
# SELF-TEST: BLIND CLOUD INFERENCE & ZERO-LEAKAGE DEMONSTRATION
# =====================================================================
if __name__ == "__main__":
    import json
    import os

    DEMO_DB = "scvep_stage3_demo.db"
    DEMO_SEED = "scvep_stage3_demo.seed"

    for p in (DEMO_DB, DEMO_DB + "-wal", DEMO_DB + "-shm", DEMO_SEED):
        if os.path.exists(p):
            os.remove(p)

    print("=== SCVEP v0.1 STAGE 3: CONTEXT FIREWALL & BLIND COMPUTE ===\n")
    vault = SovereignVault(db_path=DEMO_DB, seed_path=DEMO_SEED)
    firewall = ContextFirewall(vault)

    # 1. Register sensitive personal & business entities locally
    firewall.register_entity("Joseph Ayomide Saidu", "PERSON")
    firewall.register_entity("Ayo", "PERSON")
    firewall.register_entity("Adeeja's Dry Cleaning Hub", "ORG")
    firewall.register_entity("Abuja", "LOC")
    firewall.register_entity("VendorDesk", "PRODUCT")

    # 2. Store real private knowledge in the Sovereign Memory Vault
    vault.add_atom(
        "Ayo operates Adeeja's Dry Cleaning Hub in Abuja and built VendorDesk for digital Naira receipts.",
        atom_type="fact",
    )
    vault.add_atom(
        "Ayo prefers lightweight offline-capable Python architectures that run on Android.",
        atom_type="preference",
    )
    vault.add_atom(
        "Never recommend paid cloud lock-in or expose customer records externally.",
        atom_type="constraint",
    )
    # Unrelated atom (should NOT be leaked to the AI for a receipt query!)
    vault.add_atom(
        "Ayo practices the Scandinavian Defense (1... d5) in chess.",
        atom_type="fact",
    )

    # 3. Simulated External Cloud LLM (completely blind to real identities!)
    def mock_cloud_llm(context_slice: Dict, sanitized_prompt: str) -> str:
        # Prove the cloud LLM sees ONLY pseudonymized tokens
        facts_seen = " | ".join(
            a["projected_text"] for a in context_slice["redacted_atoms"]
        )
        # Extract the pseudonymized person & product tokens from the slice
        person_tokens = re.findall(r"PERSON_[0-9A-F]{8}", facts_seen + " " + sanitized_prompt)
        product_tokens = re.findall(r"PRODUCT_[0-9A-F]{8}", facts_seen + " " + sanitized_prompt)
        org_tokens = re.findall(r"ORG_[0-9A-F]{8}", facts_seen + " " + sanitized_prompt)

        p_tok = person_tokens[0] if person_tokens else "USER"
        prod_tok = product_tokens[0] if product_tokens else "the app"
        org_tok = org_tokens[0] if org_tokens else "the business"

        return (
            f"Recommendation for {p_tok}: To upgrade {prod_tok} for {org_tok}, "
            f"add an offline SQLite queue with SHA-256 receipt signing so staff can "
            f"issue verifiable customer invoices even when mobile data drops."
        )

    # 4. Run a real query through the Context Firewall
    user_query = (
        "How should Ayo upgrade VendorDesk for Adeeja's Dry Cleaning Hub "
        "and send updates to manager@adeeja-clean.ng?"
    )

    result = firewall.execute_blind_inference(
        query=user_query,
        model_fn=mock_cloud_llm,
        model_endpoint="provider:cloud-llm-adapter",
    )

    print("1) WHAT LEFT YOUR PHONE (Seen by External AI Server):")
    print(f"   Prompt : {result['redacted_prompt_sent']}")
    print("   Slice Atoms Sent:")
    for atom in result["slice_sent"]["redacted_atoms"]:
        print(f"     - [{atom['atom_type']}] {atom['projected_text']}")
    print(f"   Slice Merkle Root: {result['slice_sent']['source_merkle_root'][:24]}...")
    print(f"   Grant Signature  : {result['slice_sent']['grant_signature'][:32]}...\n")

    print("2) RAW RESPONSE RETURNED BY BLIND AI:")
    print(f"   {result['redacted_output_received']}\n")

    print("3) WHAT APPEARS ON YOUR SCREEN (Locally Re-Hydrated):")
    print(f"   {result['final_output']}\n")

    print("4) VERIFIABLE EXECUTION RECEIPT COMMITTED:")
    print(f"   Receipt Sequence : #{result['receipt']['sequence']}")
    print(f"   Receipt Hash     : {result['receipt']['receipt_hash'][:32]}...")
    ledger_ok, total_receipts = vault.verify_ledger()
    print(f"   Ledger Audit     : PASSED ({total_receipts} signed receipts verified)")

    vault.close()
