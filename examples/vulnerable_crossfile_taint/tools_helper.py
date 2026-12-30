"""Helper module with an unsanitized outbound SSRF sink."""

import requests


def fetch_doc(target_url: str) -> str:
    return requests.get(target_url, timeout=5).text
