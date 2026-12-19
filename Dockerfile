FROM python:3.11-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml .
COPY config ./config
COPY sql ./sql
COPY src ./src
COPY static ./static
COPY docs ./docs

RUN pip install --no-cache-dir --no-build-isolation -e .

EXPOSE 8000
CMD ["uvicorn", "watchtower.web.main:app", "--host", "0.0.0.0", "--port", "8000"]
