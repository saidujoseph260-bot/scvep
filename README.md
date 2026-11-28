# SCVEP — Sovereign Cognitive & Verifiable Execution Protocol (`v0.1.0`)

**Own Your Brain. Rent the Compute. Prove Every Thought.**

**Author & Protocol Architect:** Joseph Ayomide Saidu (`@saidujoseph260`)  
**License:** SCVEP Sovereign Source License (`SSSL-1.0`) — Free for Personal & Single-User Local Use; Commercial License Required for Hosted/Enterprise Deployments  
**Genesis Authority Status:** Cryptographically Sealed & Timestamped (`v0.1.0`)

---

## Overview

Modern AI systems conflate **inference compute** with **cognitive state**. Users surrender raw personal records, business data, and operational memory to centralized model providers—creating vendor lock-in, permanent data-harvesting exposure, and unverifiable agentic decisions.

**SCVEP (Sovereign Cognitive & Verifiable Execution Protocol)** is a zero-dependency, model-agnostic cryptographic protocol that decouples persistent human-AI memory from AI compute engines:

1. **Layer 1 — Sovereign Memory Vault (`crypto_core.py` & `vault_core.py`):**  
   Stores user facts, preferences, skills, and policy constraints inside a local-first, encrypted **Merkle Directed Acyclic Graph (Merkle-DAG)** backed by SQLite WAL. Every memory atom is content-addressed (`SHA-256`), encrypted (`AES-256-GCM` / `AEAD`), signed (`Ed25519` / `HMAC-SHA256`), and supports Git-like cryptographic rollback via `tombstone` commits.
2. **Layer 2 — Context Firewall & Ephemeral Aliaser (`firewall_core.py`):**  
   Enforces least-privilege graph slicing and per-session `HMAC-SHA256` pseudonymization (`PERSON_...`, `ORG_...`, `PRODUCT_...`, `EMAIL_...`) with rotating 128-bit session nonces. External AI models reason over sanitized slices without ever seeing real identities or unmasked secrets, while the local runtime re-hydrates responses privately on-device.
3. **Layer 3 — Verifiable Execution Ledger (`vault_core.py`):**  
   Commits every inference cycle into an append-only, hash-chained audit trail (`scvep.receipt.v1`) binding the context slice Merkle root, active policy hash, redacted prompt hash, model endpoint, and output hash.
4. **Universal Stateless Model Bridge (`model_bridge.py` & `scvep_studio.py`):**  
   Hot-swaps a single encrypted user brain seamlessly across **100% offline local reasoning**, **Ollama**, **DeepSeek**, **Groq**, **Google Gemini**, and **OpenAI-compatible** endpoints with automatic model discovery.
5. **Veritas Clearinghouse & Zero-Knowledge Escrow (`zk_escrow_engine.py` & `clearing_oracle.py`):**  
   Enables users to generate salted threshold proofs (`scvep.zkclaim.v1`) and institutional compliance dossiers (`scvep.escrow.v1`) verified by banks, fintechs, and counterparties without exposing raw financial records.

---

## Architecture

```text
+-----------------------------------------------------------------------+
|                        USER TRUST BOUNDARY                            |
|                                                                       |
|  +-------------------------------+   +-----------------------------+  |
|  |  LAYER 1: SOVEREIGN MEMORY    |   |  LAYER 3: VERIFIABLE        |  |
|  |  VAULT (SMV)                  |   |  EXECUTION LEDGER (VEL)     |  |
|  |  - Encrypted Merkle-DAG       |   |  - Hash-Chained Receipts    |  |
|  |  - Signed Memory Atoms        |   |  - Policy & Slice Binding   |  |
|  |  - Tombstone Rollback Control |   |  - Tamper & Audit Proofs    |  |
|  +---------------+---------------+   +--------------+--------------+  |
|                  |                                  ^                 |
|                  v                                  |                 |
|  +--------------------------------------------------+--------------+  |
|  |  LAYER 2: CONTEXT FIREWALL & EPHEMERAL ALIASER (CFEA)           |  |
|  |  - Least-Privilege Graph Slicing   - Per-Session HMAC Aliasing  |  |
|  |  - Signed Capability Grants        - Local Output Re-Hydration  |  |
|  +----------------------------------+------------------------------+  |
+-------------------------------------|---------------------------------+
                                      |  Sanitized Slice + Query
                                      v  (Zero Raw PII / Zero Root Keys)
+-----------------------------------------------------------------------+
|                    UNTRUSTED / STATELESS COMPUTE                      |
|     [ Offline Engine ]  [ DeepSeek ]  [ Gemini ]  [ Groq ]  [ Local ] |
+-----------------------------------------------------------------------+
