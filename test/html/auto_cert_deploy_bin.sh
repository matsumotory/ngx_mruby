#!/bin/sh
# A stand-in for the dehydrated binary, used by
# test/conf/conf.d/79-auto-cert-deploy-servername.conf. It records that it ran
# (auto_cert_deploy_ran) and the --domain value it was given
# (auto_cert_deploy_domain), both next to itself, and ignores everything else.
# test/t/cases/auto_cert_deploy_servername.rb uses these to tell whether
# Nginx::SSL::ACME::Dehydrated#auto_cert_deploy ran the command for a given
# servername, and with which name.
d=$(dirname "$0")
: > "$d/auto_cert_deploy_ran"
while [ $# -gt 0 ]; do
  if [ "$1" = "--domain" ]; then
    printf '%s' "$2" > "$d/auto_cert_deploy_domain"
  fi
  shift
done
exit 0
