#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
tls_dir="$repo_dir/remote/tls"
temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/mimivent-p3-ca.XXXXXX")"
trap 'rm -rf "$temp_dir"' EXIT
umask 077

mkdir -p "$tls_dir"
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$temp_dir/ca-key.pem" -out "$temp_dir/ca.pem" \
  -days 3650 -subj '/CN=MimiVent P3 Local Test CA' >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
  -keyout "$temp_dir/server-key.pem" -out "$temp_dir/server.csr" \
  -subj '/CN=mqtt.p3.test' >/dev/null 2>&1
cat > "$temp_dir/server.ext" <<'EOF'
subjectAltName=DNS:mqtt.p3.test
extendedKeyUsage=serverAuth
keyUsage=digitalSignature,keyEncipherment
basicConstraints=CA:FALSE
EOF
openssl x509 -req -in "$temp_dir/server.csr" \
  -CA "$temp_dir/ca.pem" -CAkey "$temp_dir/ca-key.pem" -CAcreateserial \
  -out "$temp_dir/server.pem" -days 825 -sha256 \
  -extfile "$temp_dir/server.ext" >/dev/null 2>&1

install -m 600 "$temp_dir/ca-key.pem" "$tls_dir/ca-key.pem"
install -m 644 "$temp_dir/ca.pem" "$tls_dir/ca.pem"
install -m 600 "$temp_dir/server-key.pem" "$tls_dir/server-key.pem"
install -m 644 "$temp_dir/server.pem" "$tls_dir/server.pem"
echo "本机测试 MQTT TLS 证书已生成：$tls_dir"
openssl x509 -in "$tls_dir/server.pem" -noout -subject -dates -ext subjectAltName
