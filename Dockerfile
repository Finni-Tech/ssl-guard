FROM python:3.12-slim
WORKDIR /app
COPY ssl_guard.py .
ENTRYPOINT ["python3", "ssl_guard.py"]
