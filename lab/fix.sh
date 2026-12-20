#!/bin/sh
# Demo step 6, "fix and re-scan": apply the operator's fixes live, then re-run onionleak.
#   ./fix.sh apache-status | apache-git | nginx-status | nginx-env | all
set -e
fix() { case "$1" in
  apache-status) docker compose exec -T svc-apache-leaky sh -c 'a2disconf status-leak >/dev/null && apachectl graceful' ;;
  apache-git)    docker compose exec -T svc-apache-leaky sh -c 'rm -rf /var/www/html/.git' ;;
  nginx-status)  docker compose exec -T svc-nginx-leaky sh -c "sed -i '/location = \/nginx_status/,/}/d' /etc/nginx/conf.d/default.conf && nginx -s reload" ;;
  nginx-env)     docker compose exec -T svc-nginx-leaky sh -c 'rm -f /usr/share/nginx/html/.env' ;;
  all) for f in apache-status apache-git nginx-status nginx-env; do fix $f; done ;;
  *) echo "usage: $0 apache-status|apache-git|nginx-status|nginx-env|all"; exit 2 ;;
esac; echo "applied: $1"; }
fix "$1"
