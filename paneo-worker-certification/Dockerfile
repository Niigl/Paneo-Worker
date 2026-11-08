FROM alpine:3.24.4
WORKDIR /

RUN apk add --no-cache openssl \
 && mkdir -p /cert

COPY cert.sh /cert.sh

CMD ["/bin/sh", "/cert.sh"]