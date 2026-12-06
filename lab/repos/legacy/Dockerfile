FROM scratch
# The partner's appliance rejects large key shares.
ENV GODEBUG=tlsmlkem=0
COPY legacy /legacy
ENTRYPOINT ["/legacy"]
