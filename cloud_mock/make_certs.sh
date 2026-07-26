#!/bin/sh
# Generate mock CA + server cert for config + nextunnel endpoints.
# Device verifies against /etc/ssl/meraki-ca.crt, so append mock-ca.crt there.
# Long validity covers the device's unsynced clock (curl --ignore-cert-before
# only skips the notBefore check, notAfter must be in the device's future).
set -e
cd "$(dirname "$0")"
cert_output_dir=${CERT_DIR:-data/certs}

if [ "${FORCE:-0}" != "1" ] && \
        { [ -e "$cert_output_dir/mock-ca.key" ] || \
          [ -e "$cert_output_dir/mock-ca.crt" ] || \
          [ -e "$cert_output_dir/server.key" ] || \
          [ -e "$cert_output_dir/server.crt" ]; }; then
    echo "refusing to overwrite certificates in $cert_output_dir" >&2
    echo "set FORCE=1 only when every AP can be updated with the new CA" >&2
    exit 1
fi

umask 077
mkdir -p "$cert_output_dir"

openssl genrsa -out "$cert_output_dir/mock-ca.key" 4096 2>/dev/null
openssl req -x509 -new -nodes -key "$cert_output_dir/mock-ca.key" \
    -sha256 -days 7300 -subj "/CN=MerakiMock CA" \
    -out "$cert_output_dir/mock-ca.crt"

openssl genrsa -out "$cert_output_dir/server.key" 2048 2>/dev/null
# EXTRA_SAN="IP:192.168.222.218" ./make_certs.sh adds browser-facing SANs
# (note: regenerating the CA requires re-pushing it to every AP).
cat > "$cert_output_dir/server.ext" <<EOF
subjectAltName=DNS:config-s.meraki.com,DNS:config-2037.meraki.com,DNS:nextunnel.mock.meraki.com,IP:127.0.0.1${EXTRA_SAN:+,$EXTRA_SAN}
extendedKeyUsage=serverAuth
EOF
openssl req -new -key "$cert_output_dir/server.key" \
    -subj "/CN=config-s.meraki.com" -out "$cert_output_dir/server.csr"
openssl x509 -req -in "$cert_output_dir/server.csr" \
    -CA "$cert_output_dir/mock-ca.crt" \
    -CAkey "$cert_output_dir/mock-ca.key" -CAcreateserial -days 7300 \
    -sha256 -extfile "$cert_output_dir/server.ext" \
    -out "$cert_output_dir/server.crt"
rm -f "$cert_output_dir/server.csr" "$cert_output_dir/server.ext" \
    "$cert_output_dir/mock-ca.srl"
chmod 644 "$cert_output_dir/mock-ca.crt" "$cert_output_dir/server.crt"

echo "wrote certificates to $cert_output_dir"
