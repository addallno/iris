/* iris_preload.c 的 C 侧单测：重命名导出符号后直接链接源码，避免污染 libc 符号。 */
#define _GNU_SOURCE
#include <netdb.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <assert.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(cond) do { \
    if (!(cond)) { fprintf(stderr, "CHECK 失败 @%d: %s\n", __LINE__, #cond); _exit(1); } \
} while (0)

#define getaddrinfo iris_test_getaddrinfo
#define connect iris_test_connect
int connect(int fd, const struct sockaddr *addr, socklen_t len); /* 宏重命名后的原型 */
#include "iris_preload.c"
#undef connect
#undef getaddrinfo

static void test_fake_ip_and_getaddrinfo(void) {
    /* 240.0.0.0/4 判定边界 */
    CHECK(is_fake(0xF0000000u));
    CHECK(is_fake(0xF0000001u));
    CHECK(is_fake(0xFFFFFFFFu));
    CHECK(!is_fake(0xEFFFFFFFu));
    CHECK(!is_fake(0x0F000001u));

    /* fake-ip 稳定分配与反查 */
    uint32_t a = alloc_fake("example.com");
    CHECK(a >= 0xF0000001u);
    CHECK(alloc_fake("example.com") == a);
    CHECK(alloc_fake("other.test") != a);
    CHECK(strcmp(lookup_host(a), "example.com") == 0);

    /* 域名 + AF_INET → fake-ip，端口保留 */
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    CHECK(iris_test_getaddrinfo("fake.test", "8080", &hints, &res) == 0);
    CHECK(res && res->ai_family == AF_INET && res->ai_socktype == SOCK_STREAM);
    struct sockaddr_in *sin = (struct sockaddr_in *)res->ai_addr;
    CHECK(is_fake(ntohl(sin->sin_addr.s_addr)));
    CHECK(sin->sin_port == htons(8080));
    CHECK(strcmp(lookup_host(ntohl(sin->sin_addr.s_addr)), "fake.test") == 0);
    freeaddrinfo(res);

    /* IP 字面量原样返回 */
    res = NULL;
    CHECK(iris_test_getaddrinfo("127.0.0.1", "80", &hints, &res) == 0);
    CHECK(res && res->ai_family == AF_INET);
    CHECK(ntohl(((struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr) == 0x7F000001u);
    freeaddrinfo(res);

    /* IPv6 family 原样返回 */
    res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET6;
    CHECK(iris_test_getaddrinfo("::1", "80", &hints, &res) == 0);
    CHECK(res && res->ai_family == AF_INET6);
    freeaddrinfo(res);

    /* 无 hints 时原样返回 */
    res = NULL;
    CHECK(iris_test_getaddrinfo("127.0.0.1", "80", NULL, &res) == 0);
    CHECK(res && res->ai_family == AF_INET);
    freeaddrinfo(res);
}

/* 本地 mock SOCKS5 入口：校验握手字节，回 OK 后回显一个字节 */
static void mock_socks5_child(int pfd) {
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(ls >= 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0);
    socklen_t salen = sizeof sa;
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &salen) == 0);
    CHECK(listen(ls, 1) == 0);
    unsigned char port_bytes[2] = {
        (unsigned char)(ntohs(sa.sin_port) >> 8), (unsigned char)(ntohs(sa.sin_port) & 0xff)
    };
    CHECK(write(pfd, port_bytes, 2) == 2);
    close(pfd);

    int c = accept(ls, NULL, NULL);
    CHECK(c >= 0);
    unsigned char g[3];
    CHECK(read_n(c, g, 3) == 3);
    CHECK(g[0] == 0x05 && g[1] == 0x01 && g[2] == 0x00);
    unsigned char method_ok[2] = {0x05, 0x00};
    CHECK(write(c, method_ok, 2) == 2); /* 先回应方法协商，否则双方互等 */
    unsigned char hdr[4];
    CHECK(read_n(c, hdr, 4) == 4); /* VER CMD RSV ATYP */
    CHECK(hdr[0] == 0x05 && hdr[1] == 0x01 && hdr[2] == 0x00 && hdr[3] == 0x03);
    unsigned char hlen = 0;
    CHECK(read_n(c, &hlen, 1) == 1);
    CHECK(hlen == 10);
    char host[11];
    CHECK(read_n(c, host, hlen) == hlen);
    CHECK(memcmp(host, "socks.test", 10) == 0);
    unsigned char p[2];
    CHECK(read_n(c, p, 2) == 2);
    CHECK(p[0] == 0x01 && p[1] == 0xBB); /* 443 */

    unsigned char ok[10] = {0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90};
    CHECK(write(c, ok, sizeof ok) == (ssize_t)sizeof ok);
    char b = 0;
    CHECK(read_n(c, &b, 1) == 1);
    char out = (char)(b + 1);
    CHECK(write(c, &out, 1) == 1);
    close(c);
    close(ls);
    _exit(0);
}

static void test_connect_via_entry(void) {
    int p[2];
    CHECK(pipe(p) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(p[0]);
        mock_socks5_child(p[1]);
        _exit(1);
    }
    close(p[1]);
    unsigned char port_bytes[2];
    CHECK(read_n(p[0], port_bytes, 2) == 2);
    close(p[0]);
    int entry_port = (port_bytes[0] << 8) | port_bytes[1];
    char entry[64];
    snprintf(entry, sizeof entry, "127.0.0.1:%d", entry_port);
    setenv("IRIS_ENTRY", entry, 1);

    uint32_t fake_ip = alloc_fake("socks.test");
    CHECK(is_fake(fake_ip));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_port = htons(443);
    sin.sin_addr.s_addr = htonl(fake_ip);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    CHECK(iris_test_connect(fd, (struct sockaddr *)&sin, sizeof sin) == 0);
    CHECK(write(fd, "X", 1) == 1);
    char reply = 0;
    CHECK(read_n(fd, &reply, 1) == 1);
    CHECK(reply == 'Y');
    close(fd);
    unsetenv("IRIS_ENTRY");

    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

int main(void) {
    alarm(10); /* 防止握手异常导致测试永久阻塞 */
    test_fake_ip_and_getaddrinfo();
    test_connect_via_entry();
    puts("PASS");
    return 0;
}
