#!/bin/sh
set -eu
: "${NEXUS_LAB_NONCE:?Disposable fixture nonce is required}"
mkdir -p /run/sshd /run/nexus-demo
chmod 755 /run/sshd /run/nexus-demo
ssh-keygen -q -t ed25519 -N '' -f /run/nexus-demo/host_key
touch /run/nexus-demo/authorized_keys
chmod 644 /run/nexus-demo/authorized_keys
touch /run/nexus-demo/ready
printf 'Fictional Nexus demo data\n' > /srv/notes/readme.txt
exec /usr/sbin/sshd -D -e -f /demo-sshd.conf
