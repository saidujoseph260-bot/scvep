"""
SCVEP v0.1 - Cryptographic Genesis Authority & Release Sealer (genesis_anchor.py)
Author: Joseph Ayomide Saidu (@saidujoseph260)

Provides two strategic ownership mechanisms:
1. Removable Cryptographic Genesis Authority:
   - Mints an offline Master Genesis Key held strictly by Joseph Ayomide Saidu.
   - Issues & revokes signed Conformance Certificates for authorized builders/apps.
   - Allows Licensor to toggle enforcement on/off in any protocol build.
2. Pre-GitHub Immutable Timestamp Sealer:
   - Hashes all SCVEP protocol files into a canonical Release Merkle Root.
   - Outputs a standalone JSON proof + raw SHA-256 digest ready for free
     Bitcoin blockchain anchoring via OpenTimestamps (opentimestamps.org).
"""

from datetime import datetime, timedelta, timezone
import json
import os
import secrets
from typing import Any, Dict, List, Optional

from crypto_core import KeyHierarchy, canonical_json, sha256_hex
from firewall_core import compute_merkle_root


class GenesisAuthorityError(Exception):
    """Raised when a Conformance Certificate is missing, forged, expired, or revoked."""


class SCVEPGenesisAuthority:
    """
    Controls official SCVEP protocol provenance and builder certification.
    Keep 'scvep_genesis_master.secret' strictly private—NEVER upload it to GitHub!
    """

    def __init__(
        self,
        master_secret_path: str = "scvep_genesis_master.secret",
        enforce_genesis: bool = True,
    ) -> None:
        self.master_secret_path = master_secret_path
        self.enforce_genesis = enforce_genesis  # Set False anytime to remove Genesis lock
        self.revoked_cert_ids: set = set()

        if os.path.exists(master_secret_path):
            with open(master_secret_path, "rb") as f:
                root_bytes = f.read()
        else:
            root_bytes = secrets.token_bytes(32)
            with open(master_secret_path, "wb") as f:
                f.write(root_bytes)

        self._genesis_keys = KeyHierarchy(root_bytes)
        self.genesis_public_id = self._genesis_keys.public_id

    def issue_conformance_certificate(
        self,
        builder_name: str,
        app_id: str,
        tier: str = "COMMUNITY_SINGLE_USER",
        valid_days: int = 365,
    ) -> Dict[str, Any]:
        """
        Mints a signed Conformance Certificate authorizing an app or partner
        to participate in the official SCVEP trust network.
        """
        now = datetime.now(timezone.utc)
        expires = now + timedelta(days=valid_days)

        unsigned_cert = {
            "schema": "scvep.conformance.v1",
            "cert_id": f"cert_{secrets.token_hex(10)}",
            "protocol_owner": "Joseph Ayomide Saidu (@saidujoseph260)",
            "genesis_authority_id": self.genesis_public_id,
            "licensed_builder": builder_name,
            "authorized_app_id": app_id,
            "license_tier": tier,
            "issued_at_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at_utc": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

        cert_digest = sha256_hex(canonical_json(unsigned_cert))
        genesis_sig = self._genesis_keys.sign(cert_digest.encode("utf-8"))

        return {
            **unsigned_cert,
            "cert_digest": cert_digest,
            "genesis_signature": genesis_sig,
        }

    def revoke_certificate(self, cert_id: str) -> None:
        """Instantly revokes a builder's certificate if they violate license terms."""
        self.revoked_cert_ids.add(cert_id)

    def verify_conformance_certificate(self, cert: Optional[Dict[str, Any]]) -> bool:
        """
        Verifies whether a deployment carries valid Genesis Authority approval.
        If self.enforce_genesis is False, verification passes automatically.
        """
        if not self.enforce_genesis:
            return True

        if not cert:
            raise GenesisAuthorityError(
                "MISSING GENESIS CERTIFICATE: Uncertified SCVEP deployment rejected."
            )

        cert_id = cert.get("cert_id", "")
        if cert_id in self.revoked_cert_ids:
            raise GenesisAuthorityError(
                f"REVOKED CERTIFICATE ({cert_id}): Commercial/builder grant was revoked by Licensor."
            )

        if cert.get("genesis_authority_id") != self.genesis_public_id:
            raise GenesisAuthorityError(
                "UNTRUSTED GENESIS ROOT: Certificate was not signed by Joseph Ayomide Saidu."
            )

        expires_at = datetime.strptime(
            cert["expires_at_utc"], "%Y-%m-%dT%H:%M:%SZ"
        ).replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) > expires_at:
            raise GenesisAuthorityError(
                f"EXPIRED CERTIFICATE ({cert_id}): Expired at {cert['expires_at_utc']}."
            )

        unsigned_copy = {
            k: v for k, v in cert.items() if k not in ("cert_digest", "genesis_signature")
        }
        recomputed_digest = sha256_hex(canonical_json(unsigned_copy))
        if recomputed_digest != cert.get("cert_digest"):
            raise GenesisAuthorityError("TAMPERED CERTIFICATE: Digest mismatch!")

        if not self._genesis_keys.verify(
            recomputed_digest.encode("utf-8"),
            cert["genesis_signature"],
            self.genesis_public_id,
        ):
            raise GenesisAuthorityError("INVALID GENESIS SIGNATURE!")

        return True

    def seal_release_manifest(
        self,
        project_dir: str = ".",
        version: str = "0.1.0",
        output_manifest_path: str = "SCVEP_v0.1_GENESIS_PROOF.json",
    ) -> Dict[str, Any]:
        """
        Computes SHA-256 fingerprints of every core protocol file in project_dir,
        builds a deterministic Release Merkle Root, signs it with the Master Genesis Key,
        and generates an OpenTimestamps-ready proof file for Bitcoin blockchain anchoring.
        """
        target_extensions = (".py", ".md")
        exact_names = {"LICENSE"}
        excluded_prefixes = ("scvep_demo", "scvep_stage3", "scvep_sovereign", "SCVEP_v0.1_GENESIS_PROOF")

        file_records: List[Dict[str, Any]] = []
        leaf_hashes: List[str] = []

        for filename in sorted(os.listdir(project_dir)):
            full_path = os.path.join(project_dir, filename)
            if not os.path.isfile(full_path):
                continue
            if filename.endswith(".secret") or filename.endswith(".seed") or filename.endswith(".db"):
                continue
            if any(filename.startswith(prefix) for prefix in excluded_prefixes):
                continue
            if filename in exact_names or filename.endswith(target_extensions):
                with open(full_path, "rb") as f:
                    raw_bytes = f.read()
                file_hash = sha256_hex(raw_bytes)
                file_records.append(
                    {
                        "file": filename,
                        "bytes": len(raw_bytes),
                        "sha256": file_hash,
                    }
                )
                leaf_hashes.append(file_hash)

        release_merkle_root = compute_merkle_root(leaf_hashes)
        timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        unsigned_manifest = {
            "protocol": "Sovereign Cognitive & Verifiable Execution Protocol (SCVEP)",
            "version": version,
            "creator": "Joseph Ayomide Saidu (@saidujoseph260)",
            "genesis_authority_id": self.genesis_public_id,
            "sealed_at_utc": timestamp_utc,
            "release_merkle_root": release_merkle_root,
            "file_count": len(file_records),
            "files": file_records,
        }

        manifest_sha256 = sha256_hex(canonical_json(unsigned_manifest))
        genesis_signature = self._genesis_keys.sign(manifest_sha256.encode("utf-8"))

        signed_manifest = {
            **unsigned_manifest,
            "manifest_sha256": manifest_sha256,
            "genesis_signature": genesis_sig if (genesis_sig := genesis_signature) else "",
        }

        with open(output_manifest_path, "w", encoding="utf-8") as f:
            json.dump(signed_manifest, f, indent=2)

        return signed_manifest


# =====================================================================
# SELF-TEST: SEAL YOUR INVENTION & TEST GENESIS ENFORCEMENT
# =====================================================================
if __name__ == "__main__":
    print("=== SCVEP v0.1 GENESIS AUTHORITY & RELEASE SEALER ===\n")

    # 1. Initialize your private Master Genesis Authority
    authority = SCVEPGenesisAuthority(
        master_secret_path="scvep_genesis_master.secret",
        enforce_genesis=True,
    )
    print(f"[✓] Master Genesis Key Ready (KEEP THIS SECRET FILE OFF GITHUB!)")
    print(f"    Genesis Authority ID : {authority.genesis_public_id[:38]}...\n")

    # 2. Seal all SCVEP files in your folder into a cryptographic Release Proof
    proof = authority.seal_release_manifest(
        project_dir=".",
        version="0.1.0",
        output_manifest_path="SCVEP_v0.1_GENESIS_PROOF.json",
    )
    print(f"[✓] Sealed {proof['file_count']} Protocol Files into SCVEP_v0.1_GENESIS_PROOF.json:")
    for item in proof["files"]:
        print(f"    - {item['file']:<26} | {item['sha256'][:20]}...")
    print(f"\n    Release Merkle Root : {proof['release_merkle_root']}")
    print(f"    Manifest SHA-256    : {proof['manifest_sha256']}\n")

    # 3. Issue a Conformance Certificate for your own flagship build
    my_cert = authority.issue_conformance_certificate(
        builder_name="Joseph Ayomide Saidu",
        app_id="scvep-reference-runtime",
        tier="FOUNDER_ROOT",
    )
    assert authority.verify_conformance_certificate(my_cert) is True
    print(f"[✓] Issued & Verified Founder Certificate: {my_cert['cert_id']}")

    # 4. Simulate a thief trying to run an uncertified commercial clone
    try:
        authority.verify_conformance_certificate(None)
    except GenesisAuthorityError as blocked:
        print(f"[✓] Unauthorized Clone Blocked -> {blocked}")

    # 5. Demonstrate that YOU can remove the Genesis lock anytime with one flag
    authority.enforce_genesis = False
    assert authority.verify_conformance_certificate(None) is True
    print("[✓] Toggle Check Passed: Licensor can remove Genesis lock anytime.\n")

    print("NEXT STEP TO LOCK YOUR INVENTION IN HISTORY:")
    print("1. Open https://opentimestamps.org in your phone browser.")
    print("2. Upload 'SCVEP_v0.1_GENESIS_PROOF.json' and download the '.ots' receipt.")
    print("3. Back up 'scvep_genesis_master.secret' & the '.ots' file safely in Drive.")
