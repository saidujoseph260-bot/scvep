"""
SCVEP v0.1 - Universal Stateless Model Bridge (model_bridge.py)
Author: Joseph Ayomide Saidu (@saidujoseph260)

Decouples user cognitive state from AI model providers.
Features automatic live model discovery so retired model IDs never break inference.
"""

from abc import ABC, abstractmethod
import json
import re
from typing import Any, Dict, List, Optional
import urllib.error
import urllib.request


DEFAULT_USER_AGENT = "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 SCVEP-Client/0.1.0"


class ModelBridgeError(Exception):
    """Raised when an external or local inference adapter fails."""


class StatelessModelAdapter(ABC):
    """
    Base contract for all SCVEP-compliant inference engines.
    An adapter ONLY ever receives a signed, pseudonymized `scvep.slice.v1`
    and a redacted prompt—never raw user files or unmasked identities.
    """

    def __init__(self, name: str, endpoint_id: str) -> None:
        self.name = name
        self.endpoint_id = endpoint_id

    @abstractmethod
    def infer(self, signed_slice: Dict[str, Any], redacted_prompt: str) -> str:
        """Executes stateless inference over an anonymized context slice."""

    def format_system_instruction(self, signed_slice: Dict[str, Any]) -> str:
        """
        Builds a strict, zero-trust system prompt instructing the model to
        preserve ephemeral pseudonyms (e.g., PERSON_1A2B3C4D) verbatim.
        """
        atoms = signed_slice.get("redacted_atoms", [])
        constraints = [
            f"- [POLICY CONSTRAINT] {a['projected_text']}"
            for a in atoms
            if a.get("atom_type") == "constraint"
        ]
        facts = [
            f"- [{a.get('atom_type', 'FACT').upper()}] {a['projected_text']}"
            for a in atoms
            if a.get("atom_type") != "constraint"
        ]

        lines = [
            "You are a stateless compute engine operating under the Sovereign Cognitive & Verifiable Execution Protocol (SCVEP v0.1).",
            f"Slice ID: {signed_slice.get('slice_id')} | Merkle Root: {signed_slice.get('source_merkle_root')}",
            "CRITICAL PROTOCOL RULES:",
            "1. All entities have been pseudonymized into tokens like PERSON_XXXXXXXX, ORG_XXXXXXXX, LOC_XXXXXXXX, PRODUCT_XXXXXXXX.",
            "2. Preserve those exact uppercase pseudonym tokens verbatim in your response so the client's local Context Firewall can re-hydrate them.",
            "3. Strictly obey all POLICY CONSTRAINTS listed below.",
            "",
        ]
        if constraints:
            lines.append("ACTIVE USER CONSTRAINTS:")
            lines.extend(constraints)
            lines.append("")
        if facts:
            lines.append("AUTHORIZED CONTEXT SLICE:")
            lines.extend(facts)
        else:
            lines.append("AUTHORIZED CONTEXT SLICE: (No prior memory atoms required for this query.)")

        return "\n".join(lines)


class LocalOfflineReasoningEngine(StatelessModelAdapter):
    """
    100% Offline, Zero-Internet Sovereign Inference Engine.
    Runs locally on Android/Pydroid 3 without network connectivity.
    """

    def __init__(self) -> None:
        super().__init__(
            name="offline",
            endpoint_id="local:scvep-offline-reasoner-v0.1",
        )

    def infer(self, signed_slice: Dict[str, Any], redacted_prompt: str) -> str:
        atoms = signed_slice.get("redacted_atoms", [])
        constraints = [a["projected_text"] for a in atoms if a["atom_type"] == "constraint"]
        context_items = [a["projected_text"] for a in atoms if a["atom_type"] != "constraint"]

        combined_text = redacted_prompt + " " + " ".join(context_items)
        persons = sorted(set(re.findall(r"PERSON_[0-9A-F]{8}", combined_text)))
        orgs = sorted(set(re.findall(r"ORG_[0-9A-F]{8}", combined_text)))
        products = sorted(set(re.findall(r"PRODUCT_[0-9A-F]{8}", combined_text)))

        subject = persons[0] if persons else "the operator"
        target = products[0] if products else (orgs[0] if orgs else "the target system")

        response_parts = [
            f"[Offline Sovereign Engine | Slice {signed_slice['slice_id'][:12]}]",
            f"Analysis for {subject} regarding {target}:",
        ]

        if context_items:
            response_parts.append("• Verified Context Applied:")
            for item in context_items:
                response_parts.append(f"  - {item}")
        else:
            response_parts.append(
                "• Verified Context Applied: Zero external memory atoms exposed (clean-room query)."
            )

        if constraints:
            response_parts.append("• Guardrails Enforced:")
            for rule in constraints:
                response_parts.append(f"  - {rule}")

        response_parts.append(
            f"• Execution Guidance: Process '{redacted_prompt}' using local-first, "
            f"cryptographically signed state transitions so {subject} retains full custody "
            f"without external vendor lock-in."
        )

        return "\n".join(response_parts)


class OpenAICompatibleAdapter(StatelessModelAdapter):
    """
    Universal REST Adapter for any OpenAI-compatible Chat Completions API
    (Groq, DeepSeek, OpenAI, OpenRouter, Together, Mistral, etc.)
    with automatic live model discovery if a default model ID is retired.
    """

    def __init__(
        self,
        name: str = "openai",
        api_key: str = "",
        model: str = "gpt-4o-mini",
        base_url: str = "https://api.openai.com/v1/chat/completions",
        timeout: int = 30,
    ) -> None:
        super().__init__(name=name, endpoint_id=f"rest-openai:{model}")
        self.api_key = api_key
        self.model = model
        self.base_url = base_url
        self.timeout = timeout

    def _discover_fallback_model(self) -> Optional[str]:
        """Queries the provider's /models endpoint to find an active chat model."""
        if not self.base_url.endswith("/chat/completions"):
            return None
        models_url = self.base_url[: -len("/chat/completions")] + "/models"
        req = urllib.request.Request(
            models_url,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self.api_key}",
                "User-Agent": DEFAULT_USER_AGENT,
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8")).get("data", [])
        except Exception:
            return None

        excluded = ("whisper", "tts", "guard", "embed", "orpheus", "playai", "distil")
        candidates = [
            m.get("id", "")
            for m in data
            if m.get("id") and not any(bad in m["id"].lower() for bad in excluded)
        ]
        if not candidates:
            return None

        preferred_prefixes = (
            "meta-llama/llama-4",
            "llama-3.3",
            "openai/gpt-oss",
            "qwen/",
            "llama-3.1",
            "gemma",
            "deepseek",
            "mistral",
        )
        for prefix in preferred_prefixes:
            for cid in candidates:
                if cid.lower().startswith(prefix) and cid != self.model:
                    return cid

        for cid in candidates:
            if cid != self.model:
                return cid
        return None

    def _send_chat_request(self, signed_slice: Dict[str, Any], redacted_prompt: str) -> str:
        payload = {
            "model": self.model,
            "temperature": 0.3,
            "messages": [
                {"role": "system", "content": self.format_system_instruction(signed_slice)},
                {"role": "user", "content": redacted_prompt},
            ],
        }

        req = urllib.request.Request(
            self.base_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": f"Bearer {self.api_key}",
                "User-Agent": DEFAULT_USER_AGENT,
            },
            method="POST",
        )

        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return body["choices"][0]["message"]["content"].strip()

    def infer(self, signed_slice: Dict[str, Any], redacted_prompt: str) -> str:
        if not self.api_key:
            raise ModelBridgeError(
                f"Adapter '{self.name}' has no API key configured. "
                f"Paste your API key and tap Connect first."
            )

        try:
            return self._send_chat_request(signed_slice, redacted_prompt)
        except urllib.error.HTTPError as err:
            detail = err.read().decode("utf-8", errors="ignore")
            if err.code == 404 and "model_not_found" in detail:
                fallback = self._discover_fallback_model()
                if fallback:
                    self.model = fallback
                    self.endpoint_id = f"rest-openai:{fallback}"
                    try:
                        return self._send_chat_request(signed_slice, redacted_prompt)
                    except urllib.error.HTTPError as retry_err:
                        retry_detail = retry_err.read().decode("utf-8", errors="ignore")
                        raise ModelBridgeError(
                            f"HTTP {retry_err.code} from {self.name} ({fallback}): {retry_detail[:200]}"
                        ) from retry_err
            raise ModelBridgeError(f"HTTP {err.code} from {self.name}: {detail[:200]}") from err
        except Exception as exc:
            raise ModelBridgeError(f"Network error calling {self.name}: {exc}") from exc


class GeminiRESTAdapter(StatelessModelAdapter):
    """
    Native Google Gemini REST API Adapter using Python stdlib urllib.
    Receives ONLY signed, pseudonymized SCVEP context slices.
    """

    def __init__(
        self,
        api_key: str = "",
        model: str = "gemini-2.5-flash",
        timeout: int = 30,
    ) -> None:
        super().__init__(name="gemini", endpoint_id=f"rest-gemini:{model}")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout

    def infer(self, signed_slice: Dict[str, Any], redacted_prompt: str) -> str:
        if not self.api_key:
            raise ModelBridgeError(
                "Adapter 'gemini' has no API key configured. "
                "Paste your Gemini API key and tap Connect first."
            )

        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self.model}:generateContent?key={self.api_key}"
        )
        payload = {
            "systemInstruction": {
                "parts": [{"text": self.format_system_instruction(signed_slice)}]
            },
            "contents": [
                {"role": "user", "parts": [{"text": redacted_prompt}]}
            ],
        }

        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": DEFAULT_USER_AGENT,
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                return body["candidates"][0]["content"]["parts"][0]["text"].strip()
        except urllib.error.HTTPError as err:
            detail = err.read().decode("utf-8", errors="ignore")
            raise ModelBridgeError(f"HTTP {err.code} from Gemini: {detail[:200]}") from err
        except Exception as exc:
            raise ModelBridgeError(f"Network error calling Gemini: {exc}") from exc


class OllamaLocalAdapter(StatelessModelAdapter):
    """
    Local Open-Weight LLM Adapter (Ollama / Llama.cpp HTTP server).
    """

    def __init__(
        self,
        model: str = "llama3.2",
        base_url: str = "http://127.0.0.1:11434/api/chat",
        timeout: int = 60,
    ) -> None:
        super().__init__(name="ollama", endpoint_id=f"local-ollama:{model}")
        self.model = model
        self.base_url = base_url
        self.timeout = timeout

    def infer(self, signed_slice: Dict[str, Any], redacted_prompt: str) -> str:
        payload = {
            "model": self.model,
            "stream": False,
            "messages": [
                {"role": "system", "content": self.format_system_instruction(signed_slice)},
                {"role": "user", "content": redacted_prompt},
            ],
        }
        req = urllib.request.Request(
            self.base_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": DEFAULT_USER_AGENT,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                return body["message"]["content"].strip()
        except Exception as exc:
            raise ModelBridgeError(
                f"Could not reach local Ollama server at {self.base_url}: {exc}"
            ) from exc


class ModelRouter:
    """
    Manages multiple stateless AI engines and allows instant mid-session
    hot-swapping over a single Sovereign Memory Vault.
    """

    def __init__(self) -> None:
        self._adapters: Dict[str, StatelessModelAdapter] = {}
        self.active_name: str = ""

        self.register(LocalOfflineReasoningEngine(), set_active=True)
        self.register(GeminiRESTAdapter())
        self.register(OpenAICompatibleAdapter(name="openai"))
        self.register(
            OpenAICompatibleAdapter(
                name="groq",
                model="meta-llama/llama-4-scout-17b-16e-instruct",
                base_url="https://api.groq.com/openai/v1/chat/completions",
            )
        )
        self.register(OllamaLocalAdapter())

    def register(self, adapter: StatelessModelAdapter, set_active: bool = False) -> None:
        self._adapters[adapter.name] = adapter
        if set_active or not self.active_name:
            self.active_name = adapter.name

    def switch_engine(self, name: str) -> StatelessModelAdapter:
        key = name.strip().lower()
        if key not in self._adapters:
            available = ", ".join(sorted(self._adapters.keys()))
            raise KeyError(f"Unknown engine '{name}'. Available engines: {available}")
        self.active_name = key
        return self._adapters[key]

    @property
    def active_adapter(self) -> StatelessModelAdapter:
        return self._adapters[self.active_name]

    def list_engines(self) -> List[Dict[str, str]]:
        items = []
        for name, adapter in sorted(self._adapters.items()):
            status = "ACTIVE" if name == self.active_name else "READY"
            items.append(
                {
                    "name": name,
                    "endpoint": adapter.endpoint_id,
                    "status": status,
                }
            )
        return items
