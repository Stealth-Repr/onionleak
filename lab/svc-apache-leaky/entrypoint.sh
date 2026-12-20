#!/bin/sh
# Start Apache, then issue a few loopback requests that carry a documentation-range client IP
# (RFC 5737) and the fake operator's domain, so the mod_status table shows a "public-looking"
# backend IP exactly as a real misconfigured server would. All values are invented.
apachectl -k start
sleep 2
while true; do
  curl -s -o /dev/null -H 'X-Forwarded-For: 203.0.113.10' -H 'Host: portal.northwind-demo.net' http://127.0.0.1/index.html
  curl -s -o /dev/null -H 'Host: site1.com' http://127.0.0.1/services.html
  curl -s -o /dev/null -H 'Host: site2.com' http://127.0.0.1/about.html
  sleep 20
done &
exec tail -F /var/log/apache2/access.log /var/log/apache2/error.log
