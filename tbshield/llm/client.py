"""
Unified LLM client with retry logic and multi-backend support.

Supports Ollama (local) and OpenAI-compatible APIs through a single
interface, with exponential backoff, structured logging, and
configurable timeouts.
"""

from __future__ import annotations

import logging
import time

import requests

from tbshield.config import LLMBackend, LLMConfig

logger = logging.getLogger(__name__)


class LLMClient:
    """Send prompts to an LLM backend and return raw text responses.

    Parameters
    ----------
    config : LLMConfig
        Connection and retry settings for the target model.

    Examples
    --------
    >>> from tbshield.config import LLMConfig
    >>> client = LLMClient(LLMConfig(model="llama3"))
    >>> response = client.generate("Explain buffer overflows.")
    """

    def __init__(self, config: LLMConfig) -> None:
        self.config = config
        self._session = requests.Session()
        if config.api_key:
            self._session.headers["Authorization"] = f"Bearer {config.api_key}"

    # ── Public API ───────────────────────────────────────────────────

    def generate(self, prompt: str) -> str:
        """Send *prompt* to the configured model and return the response text.

        Retries up to ``config.max_retries`` times with exponential
        backoff on transient failures.

        Returns
        -------
        str
            The model's text response, or an empty string on total failure.
        """
        for attempt in range(1, self.config.max_retries + 1):
            try:
                text = self._dispatch(prompt)
                if text:
                    return text
            except (requests.RequestException, KeyError, ValueError) as exc:
                wait = self.config.retry_backoff_seconds * (2 ** (attempt - 1))
                logger.warning(
                    "LLM call failed (attempt %d/%d): %s — retrying in %.1fs",
                    attempt,
                    self.config.max_retries,
                    exc,
                    wait,
                )
                time.sleep(wait)

        logger.error("All %d LLM attempts exhausted.", self.config.max_retries)
        return ""

    # ── Backend dispatch ─────────────────────────────────────────────

    def _dispatch(self, prompt: str) -> str:
        if self.config.backend == LLMBackend.OLLAMA:
            return self._call_ollama(prompt)
        if self.config.backend == LLMBackend.OPENAI:
            return self._call_openai(prompt)
        msg = f"Unsupported backend: {self.config.backend}"
        raise ValueError(msg)

    def _call_ollama(self, prompt: str) -> str:
        """Call the Ollama ``/api/generate`` endpoint."""
        url = f"{self.config.base_url}/api/generate"
        payload = {
            "model": self.config.model,
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": self.config.temperature,
            },
        }
        resp = self._session.post(url, json=payload, timeout=self.config.timeout_seconds)
        resp.raise_for_status()
        return resp.json().get("response", "")

    def _call_openai(self, prompt: str) -> str:
        """Call an OpenAI-compatible ``/v1/chat/completions`` endpoint."""
        url = f"{self.config.base_url}/v1/chat/completions"
        payload = {
            "model": self.config.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
        }
        resp = self._session.post(url, json=payload, timeout=self.config.timeout_seconds)
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"]
