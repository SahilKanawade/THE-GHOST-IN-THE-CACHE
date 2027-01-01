FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PORT=5000
ENV DB_PATH=/data/ghost_cache.db

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
COPY nexus/ ./nexus/

RUN mkdir -p /data \
    && useradd --system --uid 10001 ctf \
    && chown -R ctf:ctf /data /app

USER ctf

EXPOSE 5000

CMD ["sh", "-c", "gunicorn --bind 0.0.0.0:${PORT:-5000} --workers 1 --threads 4 --timeout 30 app:app"]
