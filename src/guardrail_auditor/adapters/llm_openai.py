"""OpenAI-compatible chat-completions client for the LLM parsing path (standard library only).

Works with any server that speaks the OpenAI chat-completions API (OpenAI, Azure-compatible
gateways, Ollama, LM Studio, vLLM). The key is read from the environment by Settings and is never
logged. Only used when GA_LLM_ENABLED is true.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Callable
from typing import Any

from guardrail_auditor.parsers.llm_output import LLMResource, resources_from_llm_json

SYSTEM_PROMPT = (
    "You extract cloud infrastructure resources from infrastructure-as-code. Answer with JSON "
    'only, shaped as {"resources": [{"type": str, "name": str, "format": "terraform" or '
    '"cloudformation", "properties": object, "snippet": str}]}. Use Terraform resource types '
    "(for example aws_s3_bucket) with Terraform attribute names, or CloudFormation types (for "
    "example AWS::S3::Bucket) with CloudFormation property names. Do not invent resources or "
    "values. For every resource, snippet must be text copied exactly, character for character, "
    "from the file below that declares that resource (for example its resource or Type line); "
    "never paraphrase, reformat or invent a snippet. Resources whose snippet is not found in "
    'the file are discarded. If there are no resources, answer {"resources": []}.'
)

Opener = Callable[..., Any]


class LLMClientError(RuntimeError):
    """The LLM call failed or returned an unusable response."""


class OpenAICompatibleParser:
    name = "openai-compatible"

    def __init__(
        self,
        *,
        api_key: str,
        model: str,
        base_url: str = "https://api.openai.com/v1",
        timeout_seconds: float = 20.0,
        opener: Opener = urllib.request.urlopen,
    ) -> None:
        if not base_url.startswith(("https://", "http://")):
            raise ValueError("GA_LLM_BASE_URL must be an http(s) URL")
        self._api_key = api_key
        self._model = model
        self._url = base_url.rstrip("/") + "/chat/completions"
        self._timeout = timeout_seconds
        self._opener = opener

    def __repr__(self) -> str:  # never show the key
        return f"OpenAICompatibleParser(model={self._model!r}, url={self._url!r})"

    def parse(self, filename: str, content: str) -> list[LLMResource]:
        body = {
            "model": self._model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": f"File: {filename}\n\n{content}"},
            ],
        }
        request = urllib.request.Request(  # noqa: S310 - scheme checked in __init__
            self._url,
            data=json.dumps(body).encode(),
            headers={
                "Authorization": f"Bearer {self._api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with self._opener(request, timeout=self._timeout) as response:
                payload = json.loads(response.read())
            text = payload["choices"][0]["message"]["content"]
        except Exception as exc:
            raise LLMClientError(f"LLM request failed ({type(exc).__name__})") from exc
        if not isinstance(text, str):
            raise LLMClientError("LLM response has no text content")
        return resources_from_llm_json(text, filename)
