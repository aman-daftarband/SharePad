FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt psycopg2-binary redis

COPY . .

EXPOSE 8000

CMD ["sh", "-c", "flask db upgrade && gunicorn --worker-class gthread --threads 8 --workers 1 --bind 0.0.0.0:8000 run:app"]
