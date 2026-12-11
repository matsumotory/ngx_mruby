#!/bin/sh
#
# Download the source of nginx NGINX_VERSION (the variable that the official
# nginx image sets) from nginx.org into DIR/nginx-NGINX_VERSION, after
# checking its signature. The signature must come from one of the keys
# below, the keys of the nginx developers that sign the releases
# (https://nginx.org/en/pgp_keys.html, read on 2026-12-06): the keys are
# downloaded from nginx.org, and only a signature whose primary key has one
# of these fingerprints is accepted. A release signed by a new key fails
# here until its fingerprint is added. Used by dist/Dockerfile.
#
#   sh dist/fetch_nginx.sh DIR

set -eu

if [ "$#" -ne 1 ] || [ -z "${NGINX_VERSION:-}" ]; then
    echo "usage: NGINX_VERSION=1.31.11 sh dist/fetch_nginx.sh DIR" >&2
    exit 2
fi
dir=$1

# key name on nginx.org, and the fingerprint of its primary key
keys='arut 43387825DDB1BB97EC36BA5D007C8D7C15D87369
pluknet D6786CE303D9A9022998DC6CC8464D549AF75C0A
thresh 13C82A63B603576156E30A4EA0EA981B66B0D967
sai AC50DD4E7CD5D51FD00D1F4C4DB15B66AA75322B'

mkdir -p "$dir"
cd "$dir"
GNUPGHOME=$(mktemp -d)
export GNUPGHOME
trap 'rm -rf "$GNUPGHOME"' EXIT
curl -fsSLO "https://nginx.org/download/nginx-$NGINX_VERSION.tar.gz"
curl -fsSLO "https://nginx.org/download/nginx-$NGINX_VERSION.tar.gz.asc"
echo "$keys" | while read -r name fpr; do
    curl -fsSL "https://nginx.org/keys/$name.key" -o "$GNUPGHOME/$name.key"
    gpg --batch --quiet --import "$GNUPGHOME/$name.key"
done
gpg --batch --status-fd 1 --verify "nginx-$NGINX_VERSION.tar.gz.asc" "nginx-$NGINX_VERSION.tar.gz" > "$GNUPGHOME/status" 2>/dev/null || {
    echo "fetch_nginx.sh: the signature of nginx-$NGINX_VERSION.tar.gz does not verify" >&2
    exit 1
}
# The last field of VALIDSIG is the fingerprint of the primary key.
signer=$(awk '$2 == "VALIDSIG" { print $NF }' "$GNUPGHOME/status")
if [ -z "$signer" ] || ! echo "$keys" | awk -v f="$signer" '$2 == f { found = 1 } END { exit !found }'; then
    echo "fetch_nginx.sh: nginx-$NGINX_VERSION.tar.gz is signed by '$signer', which is not one of the keys of this script" >&2
    exit 1
fi
echo "fetch_nginx.sh: nginx-$NGINX_VERSION.tar.gz is signed by $signer"
tar -xzf "nginx-$NGINX_VERSION.tar.gz"
rm -f "nginx-$NGINX_VERSION.tar.gz" "nginx-$NGINX_VERSION.tar.gz.asc"
