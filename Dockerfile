FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY pyproject.toml ./
COPY src ./src
COPY README.md ./

RUN pip install --no-cache-dir .

EXPOSE 8000 8501

CMD ["uvicorn", "voiceguard.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
