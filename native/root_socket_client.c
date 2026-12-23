/*
 * HOneClick local root-socket client.
 *
 * The main app intentionally does not request the INTERNET permission, so
 * creating an AF_INET socket in the app process fails with EPERM on Android.
 * This helper is launched through Shizuku (uid 2000, shell domain), connects
 * to the root payload on 127.0.0.1:14444, forwards stdin to the socket,
 * half-closes the write side, and forwards the response to stdout.
 */
#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int write_all(int fd, const char *buf, size_t len) {
    while (len > 0) {
        ssize_t n = write(fd, buf, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

static int copy_fd(int in, int out) {
    char buf[4096];
    for (;;) {
        ssize_t n = read(in, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return 0;
        if (write_all(out, buf, (size_t)n) != 0) return -1;
    }
}

int main(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 111;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(14444);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect");
        close(fd);
        return 112;
    }
    if (copy_fd(STDIN_FILENO, fd) != 0) {
        perror("write");
        close(fd);
        return 113;
    }
    if (shutdown(fd, SHUT_WR) != 0) {
        perror("shutdown");
        close(fd);
        return 114;
    }
    if (copy_fd(fd, STDOUT_FILENO) != 0) {
        perror("read");
        close(fd);
        return 115;
    }
    close(fd);
    return 0;
}
