FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache openssh-server openssh-keygen bash coreutils procps iproute2 python3 util-linux \
    && adduser -D -u 1000 fixture && echo 'fixture:*' | chpasswd -e
COPY sshd_config /demo-sshd.conf
COPY entrypoint.sh /demo-entrypoint.sh
ENTRYPOINT ["/bin/sh", "/demo-entrypoint.sh"]
