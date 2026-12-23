FROM python:3.12-slim

ENV PORT=8080 \
    DATA_DIR=/data \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY app.py service.py store.py planner.py versions.py dashboard.html /app/

RUN mkdir -p /data

EXPOSE 8080

CMD ["python", "app.py"]
