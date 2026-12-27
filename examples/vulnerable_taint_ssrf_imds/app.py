"""Example AI agent service with tainted SSRF and SQLi flows."""

from __future__ import annotations

import sqlite3

import requests
from fastapi import FastAPI, Request
from langchain.tools import tool

app = FastAPI()


@tool
def fetch_external_doc(url: str) -> str:
    """Fetch a document URL provided by the agent without host allowlisting."""
    resp = requests.get(url, timeout=5)
    return resp.text


@app.post("/lookup")
async def lookup_doc(request: Request) -> dict[str, str]:
    payload = await request.json()
    doc_id = payload["doc_id"]
    conn = sqlite3.connect("rag_metadata.db")
    cursor = conn.cursor()
    query = f"SELECT title FROM documents WHERE id = '{doc_id}'"
    cursor.execute(query)
    row = cursor.fetchone()
    return {"title": row[0] if row else ""}
