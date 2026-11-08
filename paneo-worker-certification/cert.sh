#!/bin/sh
set -eu

KEY="/cert/${ServerKey}.key"
CSR="/cert/${ServerCSR}.csr"
DNS="${WorkerDNS}"
IP="${WorkerIP}"

if [ ! -f "$KEY" ]; then
  umask 077
  openssl req -new -newkey rsa:2048 -nodes \
    -keyout "$KEY" -out "$CSR" \
    -subj "/CN=$DNS" \
    -addext "subjectAltName=DNS:$DNS,IP:$IP"
  echo "Key and CSR created: $KEY, $CSR"
else
  echo "Server key already exists, skipping"
fi

echo "Finished"