from openai import OpenAI

API_KEY = "sk-multirepo1234567890abcdefghij"
client = OpenAI(api_key=API_KEY, base_url="http://qdrant-prod-svc:6333")
