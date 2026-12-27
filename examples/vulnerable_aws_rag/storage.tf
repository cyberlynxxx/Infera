resource "aws_s3_bucket" "rag_corpus" {
  bucket = "acme-enterprise-rag-corpus"
}

resource "aws_opensearchserverless_collection" "rag_vectors" {
  name = "acme-rag-vectors"
  type = "VECTORSEARCH"
}

resource "aws_opensearchserverless_security_policy" "rag_net" {
  name = "acme-rag-net"
  type = "network"
  policy = jsonencode({
    Rules           = [{ ResourceType = "collection", Resource = ["collection/acme-rag-vectors"] }]
    AllowFromPublic = true
  })
}

resource "aws_opensearchserverless_security_policy" "rag_enc" {
  name = "acme-rag-enc"
  type = "encryption"
  policy = jsonencode({
    Rules       = [{ ResourceType = "collection", Resource = ["collection/acme-rag-vectors"] }]
    AWSOwnedKey = true
  })
}
