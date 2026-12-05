FROM alpine:3.22
RUN apk add --no-cache openldap openldap-back-mdb openssl
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 1389 1636
ENTRYPOINT ["/entrypoint.sh"]
