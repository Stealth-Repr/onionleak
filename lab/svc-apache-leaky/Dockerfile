# Apache 2.4 on Ubuntu so the banner is "Apache/2.4.x (Ubuntu)"
FROM ubuntu:24.04
RUN apt-get -o Acquire::Retries=6 update && apt-get -o Acquire::Retries=6 install -y --no-install-recommends apache2 curl && rm -rf /var/lib/apt/lists/*
RUN a2enmod remoteip status >/dev/null && a2dissite 000-default >/dev/null
COPY www/ /var/www/html/
RUN mv /var/www/html/dot-git /var/www/html/.git
COPY site.conf /etc/apache2/sites-available/site.conf
COPY status-leak.conf /etc/apache2/conf-available/status-leak.conf
COPY entrypoint.sh /entrypoint.sh
RUN a2ensite site >/dev/null && a2enconf status-leak >/dev/null && chmod +x /entrypoint.sh \
 && sed -i 's/^ServerTokens .*/ServerTokens OS/; s/^ServerSignature .*/ServerSignature On/' /etc/apache2/conf-available/security.conf \
 && echo "Options +FollowSymLinks" >/dev/null
EXPOSE 80
CMD ["/entrypoint.sh"]
