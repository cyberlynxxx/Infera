"""Vulnerable RAG ingestion script embedding unredacted PII records."""

from qdrant_client import QdrantClient

client = QdrantClient(url="http://qdrant.internal:6333")


def ingest_patient_records(records: list[dict[str, str]]) -> None:
    docs = [
        f"ssn={r['ssn']} email={r['email']} medical_record={r['medical_record']}"
        for r in records
    ]
    client.upsert(collection_name="patient_rag", points=[{"id": i, "payload": {"text": d}} for i, d in enumerate(docs)])
