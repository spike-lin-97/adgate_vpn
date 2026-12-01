FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY adgate ./adgate
COPY client ./client

ENV ADGATE_DATA_DIR=/data
VOLUME /data
EXPOSE 8090 1080 8088 1194
CMD ["python", "-m", "adgate"]
