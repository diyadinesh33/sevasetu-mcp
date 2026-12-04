
FROM python:3.11-slim

WORKDIR /app
RUN mkdir -p /app/config

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py .

EXPOSE 8101

CMD ["python", "server.py"]
