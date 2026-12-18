FROM alpine:3.20
WORKDIR /app
RUN apk add --no-cache python3 py3-pip openvpn iptables iproute2 openssl && addgroup -g 1000 adgate && adduser -D -u 1000 -G adgate adgate && python3 -m venv .venv
ENV PATH="/app/.venv/bin:$PATH"
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY adgate ./adgate
COPY client ./client
COPY scripts/openvpn-firewall.sh ./scripts/
COPY scripts/egress.py ./scripts/
RUN mkdir -p /data && chown 1000:1000 /data && chmod 0700 /data
ENV ADGATE_DATA_DIR=/data
CMD ["python", "-m", "adgate"]
