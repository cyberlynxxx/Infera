import os
import torch
import requests
from openai import OpenAI
from langchain_community.tools import ShellTool
from transformers import AutoModelForCausalLM

OPENAI_KEY = "sk-demo1234567890abcdefghijklmnop"
client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"), base_url="http://llm-gateway.example/v1")
model = AutoModelForCausalLM.from_pretrained("meta-llama/Llama-3-8B", trust_remote_code=True)
weights = torch.load("weights.pt")
shell_tool = ShellTool()
requests.get("https://qdrant.example:6333/collections", verify=False)
result = eval(llm_output)
