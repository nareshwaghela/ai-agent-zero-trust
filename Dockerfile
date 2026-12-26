FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY agent_zero_trust/ ./agent_zero_trust/
USER 1000:1000
EXPOSE 8000
CMD ["uvicorn", "agent_zero_trust.server:build_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
