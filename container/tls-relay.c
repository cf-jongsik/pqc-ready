#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define LISTEN_PORT 8080
#define LISTEN_BACKLOG 64
#define MAX_CONCURRENT 48
#define MAX_CMD_LINE 160
#define CONNECT_TIMEOUT_MS 4000
#define SESSION_TIMEOUT_MS 8000
#define MAX_RELAY_BYTES (256 * 1024)
#define IO_BUF_SIZE 16384
#define THREAD_STACK_BYTES (64 * 1024)

static volatile sig_atomic_t g_stop = 0;
static atomic_int g_active = 0;

static void handle_stop_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static int64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool write_all(int fd, const uint8_t *buf, size_t len, int timeout_ms) {
    size_t sent = 0;
    int64_t deadline = monotonic_ms() + timeout_ms;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int64_t rem = deadline - monotonic_ms();
            if (rem <= 0) return false;
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            if (poll(&pfd, 1, (int)rem) <= 0) return false;
            continue;
        }
        return false;
    }
    return true;
}

static void send_str(int fd, const char *s) {
    (void)write_all(fd, (const uint8_t *)s, strlen(s), 1000);
}

static bool is_allowed_tls_port(int port) {
    switch (port) {
        case 443:
        case 8443:
        case 2053:
        case 2083:
        case 2087:
        case 2096:
            return true;
        default:
            return false;
    }
}

static bool is_private_or_reserved_ipv4(uint32_t ip_host) {
    uint8_t a = (uint8_t)(ip_host >> 24);
    uint8_t b = (uint8_t)(ip_host >> 16);
    uint8_t c = (uint8_t)(ip_host >> 8);

    if (a == 0) return true;                             /* 0.0.0.0/8 */
    if (a == 10) return true;                            /* 10.0.0.0/8 */
    if (a == 100 && (b & 0xc0) == 64) return true;       /* 100.64.0.0/10 CGNAT */
    if (a == 127) return true;                           /* 127.0.0.0/8 loopback */
    if (a == 169 && b == 254) return true;               /* 169.254.0.0/16 link-local & metadata */
    if (a == 172 && (b >= 16 && b <= 31)) return true;   /* 172.16.0.0/12 */
    if (a == 192 && b == 0 && c == 0) return true;       /* 192.0.0.0/24 */
    if (a == 192 && b == 0 && c == 2) return true;       /* 192.0.2.0/24 */
    if (a == 192 && b == 88 && c == 99) return true;     /* 192.88.99.0/24 */
    if (a == 192 && b == 168) return true;               /* 192.168.0.0/16 */
    if (a == 198 && (b == 18 || b == 19)) return true;   /* 198.18.0.0/15 */
    if (a == 198 && b == 51 && c == 100) return true;    /* 198.51.100.0/24 */
    if (a == 203 && b == 0 && c == 113) return true;     /* 203.0.113.0/24 */
    if (a >= 224) return true;                           /* 224.0.0.0/4 multicast + 240.0.0.0/4 reserved */
    return false;
}

static bool is_private_or_reserved_ipv6(const struct in6_addr *addr) {
    const uint8_t *b = addr->s6_addr;
    bool first_96_zero = true;
    for (int i = 0; i < 12; i++) {
        if (b[i] != 0) {
            first_96_zero = false;
            break;
        }
    }
    /* ::/128, ::1/128, and deprecated ::/96 IPv4-compatible */
    if (first_96_zero) {
        uint32_t v4 = ((uint32_t)b[12] << 24) | ((uint32_t)b[13] << 16) |
                      ((uint32_t)b[14] << 8) | (uint32_t)b[15];
        if (v4 <= 1) return true;
        return is_private_or_reserved_ipv4(v4);
    }
    /* ::ffff:0:0/96 IPv4-mapped IPv6 */
    bool is_v4_mapped = true;
    for (int i = 0; i < 10; i++) {
        if (b[i] != 0) { is_v4_mapped = false; break; }
    }
    if (is_v4_mapped && b[10] == 0xff && b[11] == 0xff) {
        uint32_t v4 = ((uint32_t)b[12] << 24) | ((uint32_t)b[13] << 16) |
                      ((uint32_t)b[14] << 8) | (uint32_t)b[15];
        return is_private_or_reserved_ipv4(v4);
    }
    if ((b[0] & 0xfe) == 0xfc) return true;                        /* fc00::/7 ULA */
    if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) return true;        /* fe80::/10 link-local */
    if (b[0] == 0xff) return true;                                 /* ff00::/8 multicast */
    if (b[0] == 0x01 && b[1] == 0x00 && b[2] == 0 && b[3] == 0 &&
        b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0) return true; /* 100::/64 discard */
    if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8) return true; /* 2001:db8::/32 */
    if (b[0] == 0x20 && b[1] == 0x02) return true;                 /* 2002::/16 6to4 */
    if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b) return true; /* 64:ff9b::/32 NAT64 */
    return false;
}

static void set_nodelay(int fd) {
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

static int connect_upstream(const char *ip_str, int port) {
    struct sockaddr_storage ss;
    socklen_t ss_len = 0;
    int family = 0;
    memset(&ss, 0, sizeof(ss));

    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, ip_str, &v4) == 1) {
        if (is_private_or_reserved_ipv4(ntohl(v4.s_addr))) {
            errno = EACCES;
            return -1;
        }
        struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
        sin->sin_family = AF_INET;
        sin->sin_port = htons((uint16_t)port);
        sin->sin_addr = v4;
        ss_len = sizeof(*sin);
        family = AF_INET;
    } else if (inet_pton(AF_INET6, ip_str, &v6) == 1) {
        if (is_private_or_reserved_ipv6(&v6)) {
            errno = EACCES;
            return -1;
        }
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons((uint16_t)port);
        sin6->sin6_addr = v6;
        ss_len = sizeof(*sin6);
        family = AF_INET6;
    } else {
        errno = EINVAL;
        return -1;
    }

    int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    set_nodelay(fd);

    int rc = connect(fd, (struct sockaddr *)&ss, ss_len);
    if (rc < 0) {
        if (errno != EINPROGRESS) {
            close(fd);
            return -1;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int pr = poll(&pfd, 1, CONNECT_TIMEOUT_MS);
        if (pr <= 0) {
            close(fd);
            errno = (pr == 0) ? ETIMEDOUT : errno;
            return -1;
        }
        int so_err = 0;
        socklen_t err_len = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) < 0 || so_err != 0) {
            close(fd);
            errno = so_err ? so_err : ECONNREFUSED;
            return -1;
        }
    }
    return fd;
}

static void relay_bidirectional(int client_fd, int upstream_fd,
                                const uint8_t *pipelined, size_t pipelined_len) {
    int64_t deadline = monotonic_ms() + SESSION_TIMEOUT_MS;
    size_t c2u_total = 0;
    size_t u2c_total = 0;
    bool client_eof = false;
    bool upstream_eof = false;
    uint8_t buf[IO_BUF_SIZE];

    if (pipelined_len > 0) {
        if (!write_all(upstream_fd, pipelined, pipelined_len, 2000)) return;
        c2u_total += pipelined_len;
    }

    while (!client_eof || !upstream_eof) {
        int64_t rem = deadline - monotonic_ms();
        if (rem <= 0) break;

        struct pollfd fds[2];
        fds[0].fd = client_eof ? -1 : client_fd;
        fds[0].events = POLLIN;
        fds[0].revents = 0;
        fds[1].fd = upstream_eof ? -1 : upstream_fd;
        fds[1].events = POLLIN;
        fds[1].revents = 0;

        int pr = poll(fds, 2, (int)rem);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) break;

        if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t n = recv(client_fd, buf, sizeof(buf), 0);
            if (n > 0) {
                c2u_total += (size_t)n;
                if (c2u_total > MAX_RELAY_BYTES) break;
                if (!write_all(upstream_fd, buf, (size_t)n, 2000)) break;
            } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                client_eof = true;
                (void)shutdown(upstream_fd, SHUT_WR);
            }
        }

        if (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t n = recv(upstream_fd, buf, sizeof(buf), 0);
            if (n > 0) {
                u2c_total += (size_t)n;
                if (u2c_total > MAX_RELAY_BYTES) break;
                if (!write_all(client_fd, buf, (size_t)n, 2000)) break;
            } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                upstream_eof = true;
                (void)shutdown(client_fd, SHUT_WR);
            }
        }
    }
}

static void *handle_client(void *arg) {
    int client_fd = (int)(intptr_t)arg;
    set_nodelay(client_fd);

    uint8_t hdr_buf[2048];
    size_t hdr_len = 0;
    size_t nl_pos = 0;
    bool found_nl = false;
    int64_t cmd_deadline = monotonic_ms() + 3000;

    while (!found_nl && hdr_len < sizeof(hdr_buf)) {
        int64_t rem = cmd_deadline - monotonic_ms();
        if (rem <= 0) break;
        struct pollfd pfd = { .fd = client_fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, (int)rem);
        if (pr <= 0) break;
        ssize_t n = recv(client_fd, hdr_buf + hdr_len, sizeof(hdr_buf) - hdr_len, 0);
        if (n <= 0) break;
        for (ssize_t i = 0; i < n; i++) {
            if (hdr_buf[hdr_len + (size_t)i] == '\n') {
                nl_pos = hdr_len + (size_t)i;
                found_nl = true;
                break;
            }
        }
        hdr_len += (size_t)n;
        if (!found_nl && hdr_len > MAX_CMD_LINE) break;
    }

    if (!found_nl || nl_pos > MAX_CMD_LINE) {
        send_str(client_fd, "ERR bad_command\n");
        goto done;
    }

    char line[MAX_CMD_LINE + 1];
    memcpy(line, hdr_buf, nl_pos);
    line[nl_pos] = '\0';
    if (nl_pos > 0 && line[nl_pos - 1] == '\r') {
        line[nl_pos - 1] = '\0';
    }

    /* Fast raw-TCP readiness probe */
    if (strcmp(line, "PING") == 0) {
        send_str(client_fd, "PONG\n");
        goto done;
    }

    /* HTTP health probe compatibility (for getTcpPort(8080).fetch("http://container/health")) */
    if (strncmp(line, "GET /health", 11) == 0 || strncmp(line, "HEAD /health", 12) == 0) {
        send_str(client_fd,
                 "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
        goto done;
    }

    /* Protocol: CONNECT <ip_literal> <port>\n */
    if (strncmp(line, "CONNECT ", 8) != 0) {
        send_str(client_fd, "ERR unsupported_command\n");
        goto done;
    }

    char *sp = strchr(line + 8, ' ');
    if (!sp || sp == line + 8 || sp[1] == '\0') {
        send_str(client_fd, "ERR invalid_connect_syntax\n");
        goto done;
    }
    *sp = '\0';
    const char *ip_str = line + 8;
    const char *port_str = sp + 1;
    char *endptr = NULL;
    long port_val = strtol(port_str, &endptr, 10);
    if (!endptr || *endptr != '\0' || port_val < 1 || port_val > 65535 || !is_allowed_tls_port((int)port_val)) {
        send_str(client_fd, "ERR port_not_allowed\n");
        goto done;
    }

    int upstream_fd = connect_upstream(ip_str, (int)port_val);
    if (upstream_fd < 0) {
        if (errno == EACCES) {
            send_str(client_fd, "ERR blocked_address\n");
        } else if (errno == ETIMEDOUT) {
            send_str(client_fd, "ERR connect_timeout\n");
        } else {
            send_str(client_fd, "ERR connect_failed\n");
        }
        goto done;
    }

    if (!write_all(client_fd, (const uint8_t *)"OK\n", 3, 1000)) {
        close(upstream_fd);
        goto done;
    }

    size_t extra_off = nl_pos + 1;
    size_t extra_len = (hdr_len > extra_off) ? (hdr_len - extra_off) : 0;
    relay_bidirectional(client_fd, upstream_fd, hdr_buf + extra_off, extra_len);
    close(upstream_fd);

done:
    close(client_fd);
    atomic_fetch_sub(&g_active, 1);
    return NULL;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, handle_stop_signal);
    signal(SIGINT, handle_stop_signal);

    int listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd < 0) return 1;

    int one = 1;
    (void)setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(LISTEN_PORT);

    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(listen_fd);
        return 2;
    }
    if (listen(listen_fd, LISTEN_BACKLOG) < 0) {
        close(listen_fd);
        return 3;
    }

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, THREAD_STACK_BYTES);

    while (!g_stop) {
        struct pollfd pfd = { .fd = listen_fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 500);
        if (pr <= 0) continue;

        int client_fd = accept4(listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (client_fd < 0) continue;

        if (atomic_fetch_add(&g_active, 1) >= MAX_CONCURRENT) {
            atomic_fetch_sub(&g_active, 1);
            send_str(client_fd, "ERR busy\n");
            close(client_fd);
            continue;
        }

        pthread_t tid;
        if (pthread_create(&tid, &attr, handle_client, (void *)(intptr_t)client_fd) != 0) {
            atomic_fetch_sub(&g_active, 1);
            close(client_fd);
        }
    }

    pthread_attr_destroy(&attr);
    close(listen_fd);
    return 0;
}
