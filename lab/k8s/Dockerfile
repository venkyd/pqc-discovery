FROM alpine:3.22
RUN apk add --no-cache kubectl openssl
COPY vendor/cert-manager.crds.yaml manifests.yaml seed.sh /seed/
RUN chmod +x /seed/seed.sh
ENTRYPOINT ["/seed/seed.sh"]
