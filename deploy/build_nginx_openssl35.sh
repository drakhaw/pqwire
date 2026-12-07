#!/usr/bin/env bash
# Build nginx statically linked with OpenSSL 3.5 LTS, for distros whose packaged
# nginx uses an older OpenSSL (e.g. Ubuntu 24.04 / Debian 12 ship OpenSSL 3.0,
# which has no ML-KEM). Tested: nginx 1.28.3 + OpenSSL 3.5.10.
#
#   sudo apt install -y build-essential git libpcre2-dev zlib1g-dev
#   ./deploy/build_nginx_openssl35.sh            # installs to /opt/nginx-pq
#
# Override versions/prefix: NGINX_TAG=release-1.28.3 OPENSSL_TAG=openssl-3.5.10 PREFIX=/opt/nginx-pq
set -euo pipefail

NGINX_TAG=${NGINX_TAG:-release-1.28.3}
OPENSSL_TAG=${OPENSSL_TAG:-openssl-3.5.10}
PREFIX=${PREFIX:-/opt/nginx-pq}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

cd "$WORK"
git clone -q --depth 1 -b "$OPENSSL_TAG" https://github.com/openssl/openssl.git openssl
git clone -q --depth 1 -b "$NGINX_TAG" https://github.com/nginx/nginx.git nginx
cd nginx
./auto/configure --prefix="$PREFIX" \
  --with-http_ssl_module --with-http_v2_module --with-http_realip_module \
  --with-openssl=../openssl --with-openssl-opt="no-tests no-docs"
make -j"$(nproc)"
sudo make install
install -d "$PREFIX/bin"
sudo install -m 755 ../openssl/.openssl/bin/openssl "$PREFIX/bin/openssl"   # PQ-capable s_client for checks

"$PREFIX/sbin/nginx" -V 2>&1 | grep -o 'built with OpenSSL [0-9.]*'
echo "Done. Put deploy/nginx-hybrid-tls.conf in $PREFIX/conf and run deploy/verify_hybrid_tls.sh"
