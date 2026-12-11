from __future__ import annotations

import os
from functools import lru_cache
from typing import Any

from openai import AsyncOpenAI
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.providers.openai import OpenAIProvider

from app.config import settings


@lru_cache(maxsize=8)
def build_llm_model(model_spec: str | None = None) -> Any:
    """Build a shared pydantic-ai model with explicit retry behavior.

    The OpenAI SDK defaults to internal retries. In combination with
    ``pydantic-ai`` retries this multiplies a large PoC request timeout by an
    opaque factor. Keep SDK retries disabled and let ``run_with_retry`` own the
    externally visible retry budget.
    """
    spec = (model_spec or settings.llm_model).strip()
    if spec.startswith("openai-chat:"):
        model_name = spec.split(":", 1)[1]
        client = AsyncOpenAI(
            base_url=os.getenv("OPENAI_BASE_URL") or None,
            api_key=os.getenv("OPENAI_API_KEY") or "api-key-not-set",
            timeout=settings.llm_timeout,
            max_retries=settings.llm_sdk_max_retries,
        )
        return OpenAIChatModel(
            model_name,
            provider=OpenAIProvider(openai_client=client),
        )
    return spec
