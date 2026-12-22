# Gateway WireGuard: cho phép máy Windows (Nessus cài sẵn) định tuyến vào mạng lab 172.30.50.0/24
FROM alpine:3.22
RUN apk add --no-cache wireguard-tools iptables iproute2
COPY entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh && chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
