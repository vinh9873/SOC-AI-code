FROM ghcr.io/thehive-project/ldap_query:3
USER root
COPY soc-lab-ldaps-ca.pem /usr/local/share/ca-certificates/soc-lab-ldaps-ca.crt
RUN update-ca-certificates
