import json
from typing import Protocol

import yaml
from openai import OpenAI, OpenAIError


class Provider(Protocol):
    def complete(self, prompt: str) -> str:
        ...



class ProviderUnavailable(RuntimeError):
    """Raised when a provider cannot complete a request."""



class MockProvider:
    def complete(self, prompt: str) -> str:
        return json.dumps(
            {
                "explanation": "An audit rule flagged a policy deviation.",
                "risk_context": "Review the finding to assess its operational impact.",
                "remediation": [
                    "Compare the observed value with the expected threshold.",
                    "Review the finding with the Kerberos administrator.",
                ],
            }
        )

ADVISORY_SCHEMA = {
    "type": "object",
    "properties": {
        "explanation": {"type": "string"},
        "risk_context": {"type": "string"},
        "remediation": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["explanation", "risk_context", "remediation"],
    "additionalProperties": False,
}

class OpenAIProvider:
    def __init__(self, model: str, temperature: float):
        self.model = model
        self.temperature = temperature

    @classmethod
    def from_config(cls, path: str = "config/app.yaml") -> "OpenAIProvider":
        with open(path, encoding="utf-8") as handle:
            settings = yaml.safe_load(handle)["ai"]

        return cls(
            model=settings["model"],
            temperature=settings["temperature"],
        )
    
    def complete(self, prompt: str) -> str:
        try:
            with OpenAI(max_retries=0, timeout=30.0) as client:
                response = client.responses.create(
                    model=self.model,
                    input=prompt,
                    temperature=self.temperature,
                    store=False,
                    text={
                        "format": {
                            "type": "json_schema",
                            "name": "kerbo_s_advisory",
                            "strict": True,
                            "schema": ADVISORY_SCHEMA,
                        }
                    },
                )
        except OpenAIError as exc:
            raise ProviderUnavailable(
                f"OpenAI request failed ({type(exc).__name__})."
            ) from exc

        return response.output_text