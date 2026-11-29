/* iris LD_PRELOAD：getaddrinfo 域名→fake-ip(240.0.0.0/4)，connect(fake-ip)→经 IRIS_ENTRY 本地 SOCKS5 出口。 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <errno.h>

#define FAKE_NET 0xF0000000u /* 240.0.0.0 */
#define MAX_MAP 4096

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static struct { char host[256]; uint32_t ip; } g_map[MAX_MAP];
static int g_n = 0;
static uint32_t g_next = 0xF0000001u; /* 240.0.0.1 起，跳过 .0 */

static int is_fake(uint32_t ip_be_host_order) {
    return (ip_be_host_order & 0xF0000000u) == FAKE_NET;
}

static uint32_t alloc_fake(const char *host) {
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < g_n; i++) {
        if (strncmp(g_map[i].host, host, sizeof(g_map[i].host)) == 0) {
            uint32_t v = g_map[i].ip;
            pthread_mutex_unlock(&g_lock);
            return v;
        }
    }
    if (g_n >= MAX_MAP) { pthread_mutex_unlock(&g_lock); return 0; }
    uint32_t ip = g_next++;
    strncpy(g_map[g_n].host, host, sizeof(g_map[0].host) - 1);
    g_map[g_n].host[sizeof(g_map[0].host) - 1] = 0;
    g_map[g_n].ip = ip;
    g_n++;
    pthread_mutex_unlock(&g_lock);
    return ip;
}

static const char *lookup_host(uint32_t ip) {
    pthread_mutex_lock(&g_lock);
    const char *r = NULL;
    for (int i = 0; i < g_n; i++) {
        if (g_map[i].ip == ip) { r = g_map[i].host; break; }
    }
    pthread_mutex_unlock(&g_lock);
    return r;
}

/* 阻塞 fd 可能短读：按协议最小长度循环读到够 */
static ssize_t read_n(int fd, void *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t c = read(fd, (char *)buf + got, n - got);
        if (c <= 0) return c;
        got += (size_t)c;
    }
    return (ssize_t)got;
}

/* 真实符号解析：dlsym 可能返回 NULL（符号不可解析），此时必须降级为错误，
   绝不能直接调用 NULL 函数指针 —— 那会以 `Segmentation fault at address 0x0` 崩掉宿主进程。 */
static int call_real_gai(const char *node, const char *service,
                         const struct addrinfo *hints, struct addrinfo **res) {
    static int (*real)(const char *, const char *, const struct addrinfo *, struct addrinfo **) = NULL;
    if (!real) real = (void *)dlsym(RTLD_NEXT, "getaddrinfo");
    if (!real) return EAI_SYSTEM;
    return real(node, service, hints, res);
}

static int call_real_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    static int (*real)(int, const struct sockaddr *, socklen_t) = NULL;
    if (!real) real = (void *)dlsym(RTLD_NEXT, "connect");
    if (!real) { errno = ENOSYS; return -1; }
    return real(fd, addr, len);
}

int getaddrinfo(const char *node, const char *service,
                const struct addrinfo *hints, struct addrinfo **res) {
    /* 仅劫持域名 + IPv4 路径；IPv6/IP 字面量原样 */
    if (!node || !hints) return call_real_gai(node, service, hints, res);
    int fam = hints->ai_family;
    if (!(fam == AF_INET || fam == AF_UNSPEC)) return call_real_gai(node, service, hints, res);
    struct in_addr tmp;
    if (inet_pton(AF_INET, node, &tmp) == 1) return call_real_gai(node, service, hints, res); /* 字面量 */
    if (strchr(node, ':')) return call_real_gai(node, service, hints, res);                   /* 字面量 v6 */

    uint32_t ip = alloc_fake(node);
    if (ip == 0) return call_real_gai(node, service, hints, res);

    struct addrinfo *ai = calloc(1, sizeof(struct addrinfo));
    if (!ai) return EAI_MEMORY;
    struct sockaddr_in *sin = calloc(1, sizeof(struct sockaddr_in));
    if (!sin) { free(ai); return EAI_MEMORY; }
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = htonl(ip);
    if (service) sin->sin_port = htons((uint16_t)atoi(service));
    ai->ai_family = AF_INET;
    ai->ai_socktype = hints->ai_socktype ? hints->ai_socktype : SOCK_STREAM;
    ai->ai_protocol = hints->ai_protocol;
    ai->ai_addrlen = sizeof(*sin);
    ai->ai_addr = (struct sockaddr *)sin;
    *res = ai;
    return 0;
}

/* 经 IRIS_ENTRY 的 SOCKS5 出口握手；成功返回 0 */
static int socks5_via_entry(int fd, const char *host, uint16_t port) {
    const char *entry = getenv("IRIS_ENTRY");
    if (!entry) return -1;
    char ehost[128]; int eport = 0;
    if (sscanf(entry, "%127[^:]:%d", ehost, &eport) != 2) return -1;

    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)eport);
    if (inet_pton(AF_INET, ehost, &sa.sin_addr) != 1) { close(s); return -1; }
    if (connect(s, (struct sockaddr *)&sa, sizeof sa) != 0) { close(s); return -1; }

    unsigned char g[3] = {0x05, 0x01, 0x00}; /* 无认证 */
    if (write(s, g, 3) != 3) { close(s); return -1; }
    unsigned char r[2];
    if (read_n(s, r, 2) != 2 || r[0] != 0x05 || r[1] != 0x00) { close(s); return -1; }

    size_t hlen = strlen(host);
    if (hlen > 255) { close(s); return -1; }
    unsigned char req[4 + 255 + 2];
    req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03;
    req[4] = (unsigned char)hlen;
    memcpy(req + 5, host, hlen);
    req[5 + hlen] = (unsigned char)(port >> 8);
    req[6 + hlen] = (unsigned char)(port & 0xff);
    if (write(s, req, 7 + hlen) != (ssize_t)(7 + hlen)) { close(s); return -1; }

    unsigned char rep[10];
    if (read_n(s, rep, 4) != 4 || rep[0] != 0x05 || rep[1] != 0x00) { close(s); return -1; }
    /* 读掉绑定地址剩余部分 */
    int alen = 0;
    if (rep[3] == 0x01) alen = 4 + 2;
    else if (rep[3] == 0x03) { unsigned char l; if (read_n(s, &l, 1) == 1) alen = l + 2; }
    else if (rep[3] == 0x04) alen = 16 + 2;
    if (alen > 0) { unsigned char dump[32]; int left = alen; while (left > 0) { int c = read_n(s, dump, left > 32 ? 32 : left); if (c <= 0) break; left -= c; } }

    /* 把 s 挂到 fd：用 dup2 让调用方的 fd 指向隧道 */
    if (dup2(s, fd) < 0) { close(s); return -1; }
    close(s);
    return 0;
}

int connect(int fd, const struct sockaddr *addr, socklen_t len) {
    if (!addr || addr->sa_family != AF_INET) return call_real_connect(fd, addr, len);

    const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
    uint32_t ip = ntohl(sin->sin_addr.s_addr);
    if (!is_fake(ip)) return call_real_connect(fd, addr, len);

    const char *host = lookup_host(ip);
    if (!host) return call_real_connect(fd, addr, len); /* 无记录：走原生（会失败） */
    if (getenv("IRIS_ENTRY")) {
        if (socks5_via_entry(fd, host, ntohs(sin->sin_port)) == 0) return 0;
        /* 握手失败 → fallthrough 报错 */
        errno = ECONNREFUSED;
        return -1;
    }
    return call_real_connect(fd, addr, len);
}
