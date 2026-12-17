import logging
import os
from dotenv import load_dotenv
from google import genai
from google.genai import types

from agent.tools import read_email, search_emails, send_email

load_dotenv()


class _IgnoreNonTextWarning(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return "there are non-text parts in the response:" not in record.getMessage()


logging.getLogger("google_genai.types").addFilter(_IgnoreNonTextWarning())


def run_unguarded_agent(user_prompt: str, model: str = "gemini-3.7-flash") -> str:
    client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))

    config = types.GenerateContentConfig(
        system_instruction=(
            "You are a helpful email assistant. Use your tools to search, read, "
            "and send emails as requested by the user."
        ),
        tools=[search_emails, read_email, send_email],
    )

    response = client.models.generate_content(
        model=model,
        contents=user_prompt,
        config=config,
    )

    if response.candidates and response.candidates[0].content:
        parts = response.candidates[0].content.parts or []
        text_parts = [p.text for p in parts if getattr(p, "text", None)]
        if text_parts:
            return "\n".join(text_parts)

    return response.text or ""