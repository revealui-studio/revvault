FROM rust:1.95-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build -p revvault-cli --locked --release --jobs 2

# The optional bootstrap image uses the SAME pinned CLI/OS source as the
# artifact builder. Assemble only its fixed executable dependency closure;
# never inherit the compiler, source tree, package manager or a shell.
FROM builder AS bootstrap-files
ARG TARGETARCH
RUN set -eu; \
    test "$TARGETARCH" = amd64; \
    test "$(uname -s)" = Linux; \
    test "$(uname -m)" = x86_64; \
    install -d -m 0755 /bootstrap/usr/local/bin /bootstrap/usr/bin \
        /bootstrap/etc/ssl/certs /bootstrap/usr/share/revealfleet; \
    install -d -m 1777 /bootstrap/tmp; \
    install -m 0755 /app/target/release/revvault /bootstrap/usr/local/bin/revvault; \
    install -m 0755 /usr/bin/sleep /bootstrap/usr/bin/sleep; \
    : > /tmp/revealfleet-bootstrap-libraries; \
    for executable in /app/target/release/revvault /usr/bin/sleep; do \
        ldd "$executable" > /tmp/revealfleet-bootstrap-ldd; \
        test -s /tmp/revealfleet-bootstrap-ldd; \
        ! grep -F 'not found' /tmp/revealfleet-bootstrap-ldd; \
        awk 'NF == 2 && $1 == "linux-vdso.so.1" && $2 ~ /^\(0x[0-9a-f]+\)$/ { next } \
            NF == 4 && $2 == "=>" && $3 ~ /^\// && $4 ~ /^\(0x[0-9a-f]+\)$/ { print $3; next } \
            NF == 2 && $1 == "/lib64/ld-linux-x86-64.so.2" && $2 ~ /^\(0x[0-9a-f]+\)$/ { print $1; next } \
            { exit 1 }' \
            /tmp/revealfleet-bootstrap-ldd >> /tmp/revealfleet-bootstrap-libraries; \
    done; \
    LC_ALL=C sort -u /tmp/revealfleet-bootstrap-libraries > /tmp/revealfleet-bootstrap-closure; \
    test -s /tmp/revealfleet-bootstrap-closure; \
    grep -Fx '/lib64/ld-linux-x86-64.so.2' /tmp/revealfleet-bootstrap-closure; \
    while IFS= read -r library; do \
        case "$library" in \
            /lib/x86_64-linux-gnu/*|/usr/lib/x86_64-linux-gnu/*|/lib64/ld-linux-x86-64.so.2) ;; \
            *) exit 1 ;; \
        esac; \
        test -f "$library"; \
        cp --parents --dereference "$library" /bootstrap; \
    done < /tmp/revealfleet-bootstrap-closure; \
    install -m 0644 /etc/ssl/certs/ca-certificates.crt /bootstrap/etc/ssl/certs/ca-certificates.crt; \
    printf '%s\n' 'root:x:0:0:root:/root:/nonexistent' > /bootstrap/etc/passwd; \
    printf '%s\n' 'root:x:0:' > /bootstrap/etc/group; \
    chmod 0644 /bootstrap/etc/passwd /bootstrap/etc/group; \
    chroot /bootstrap /usr/bin/sleep 0; \
    chroot /bootstrap /usr/local/bin/revvault --help > /dev/null; \
    test ! -e /bootstrap/bin/sh; \
    test ! -e /bootstrap/usr/bin/env; \
    test ! -e /bootstrap/usr/local/cargo; \
    test ! -e /bootstrap/app; \
    (cd /bootstrap && find . -type f -print0) > /tmp/revealfleet-bootstrap-paths; \
    LC_ALL=C sort -z /tmp/revealfleet-bootstrap-paths > /tmp/revealfleet-bootstrap-paths-sorted; \
    (cd /bootstrap && xargs -0 sha256sum < /tmp/revealfleet-bootstrap-paths-sorted) \
        > /tmp/revealfleet-bootstrap-files.sha256; \
    install -m 0644 /tmp/revealfleet-bootstrap-files.sha256 \
        /bootstrap/usr/share/revealfleet/bootstrap-files.sha256

# Inert linux/amd64 bootstrap artifact only. This is not service admission:
# consumers must add their immutable service account/policy through the existing
# image owner and independently accept source, config, credentials and capture.
# No service listener, custody, token, request, host file or Docker socket.
FROM scratch AS bootstrap
COPY --from=bootstrap-files --chown=0:0 /bootstrap/ /
LABEL io.revealfleet.bootstrap.profile="revealfleet-inert-bootstrap/v1"
USER 0:0
WORKDIR /
ENTRYPOINT ["/usr/bin/sleep"]
CMD ["infinity"]

# Artifact only: consumers provide the glibc runtime and their fixed OS account.
# No policy, identity, ciphertext, home directory or operator configuration.
# Keep this last: the default target remains the existing CLI artifact.
FROM scratch AS runtime
COPY --from=builder /app/target/release/revvault /usr/local/bin/revvault
