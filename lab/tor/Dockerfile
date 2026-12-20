FROM alpine:3.20
RUN for i in 1 2 3 4 5 6; do apk add --no-cache tor && break || { echo "apk failed, retry $i"; sleep 8; }; done \
 && command -v tor && mkdir -p /var/lib/tor && chown -R tor /var/lib/tor && chmod 700 /var/lib/tor
COPY torrc /etc/tor/torrc
USER tor
# create the parent of the hidden-service dirs at start (works even on an already-created volume)
CMD ["sh", "-c", "mkdir -p /var/lib/tor/hs && chmod 700 /var/lib/tor/hs && exec tor -f /etc/tor/torrc"]
