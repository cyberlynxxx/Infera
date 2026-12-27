"""Model loader referencing legacy pickle weights."""

from __future__ import annotations

import torch


def load_weights():
    return torch.load("checkpoints/rag-reranker.pt")
