# Image for test/containers/run.sh: systemd on Debian, with the Go toolchain so
# that install.sh can build Doppler from the checkout (source mode).
FROM golang:1.26-bookworm AS go

FROM jrei/systemd-debian:12
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl openssl ca-certificates python3 \
      chromium firefox-esr libnss3-tools socat \
 && rm -rf /var/lib/apt/lists/*
COPY --from=go /usr/local/go /usr/local/go
ENV PATH=/usr/local/go/bin:$PATH
