# syntax=docker/dockerfile:1

FROM alpine:3.21 AS builder
RUN apk add --no-cache gcc musl-dev
WORKDIR /src
COPY tls-relay.c .
RUN gcc -static -Os -s -flto \
    -fno-asynchronous-unwind-tables -fno-unwind-tables \
    -ffunction-sections -fdata-sections -Wl,--gc-sections \
    -Wall -Wextra -Werror -pthread \
    -o /tls-relay /src/tls-relay.c

# Minimal single-binary scratch image (~13 KB uncompressed, <1 ms cold process start)
FROM scratch
COPY --from=builder /tls-relay /tls-relay
EXPOSE 8080
ENTRYPOINT ["/tls-relay"]
