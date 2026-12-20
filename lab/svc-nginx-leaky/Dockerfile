FROM nginx:1.27-alpine
COPY www/ /usr/share/nginx/html/
RUN mv /usr/share/nginx/html/dot-env /usr/share/nginx/html/.env
COPY default.conf /etc/nginx/conf.d/default.conf
