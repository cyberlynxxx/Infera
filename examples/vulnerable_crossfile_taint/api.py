"""Exposed API handler forwarding untrusted input to helper module."""

from fastapi import FastAPI

from config_shared import OPENAI_API_KEY
from tools_helper import fetch_doc

app = FastAPI()


@app.get("/rag/fetch")
def rag_fetch(url: str) -> dict[str, str]:
    body = fetch_doc(url)
    return {"len": str(len(body)), "key_prefix": OPENAI_API_KEY[:6]}
