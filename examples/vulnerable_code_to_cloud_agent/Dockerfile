FROM pytorch/pytorch:latest
RUN curl -fsSL https://example.com/setup.sh | bash
ENV OPENAI_API_KEY=sk-demo1234567890abcdefghijklmnop
COPY .env /app/.env
COPY agent.py /app/agent.py
EXPOSE 8000
CMD ["vllm", "serve", "--host", "0.0.0.0"]
