/*
 * Copyright (c) 2025 Todd T. Fries <todd@fries.net>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * libstash - I/O operations
 * ISC License
 */

#include "stash.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

/* Global buffer pool (set by stash_init) */
static struct stash_bufpool *g_bufpool = NULL;

/* File I/O with buffer pool */

int stash_pwrite_full(int fd, const void *buf, size_t count, off_t offset) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t remaining = count;
    
    while (remaining > 0) {
        ssize_t n = pwrite(fd, p, remaining, offset);
        if (n <= 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += n;
        remaining -= n;
        offset += n;
    }
    return 0;
}

int stash_pread_full(int fd, void *buf, size_t count, off_t offset) {
    uint8_t *p = (uint8_t *)buf;
    size_t remaining = count;
    
    while (remaining > 0) {
        ssize_t n = pread(fd, p, remaining, offset);
        if (n <= 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += n;
        remaining -= n;
        offset += n;
    }
    return 0;
}

/* Set when a client read or write failed during this request: the
 * connection is then in an unknown state (half a response sent, or a
 * body left unread) and must not be kept alive. */
static int g_conn_broken;

void
stash_conn_broken_set(void)
{
	g_conn_broken = 1;
}

int
stash_conn_broken(void)
{
	return g_conn_broken;
}

void
stash_conn_broken_reset(void)
{
	g_conn_broken = 0;
}

/* Sequential write. send() so a socket gets MSG_NOSIGNAL; fall back for files. */
int stash_write_full(int fd, const void *buf, size_t count) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t left = count;

    while (left > 0) {
        ssize_t n = send(fd, p, left, MSG_NOSIGNAL);
        if (n < 0 && errno == ENOTSOCK)
            n = write(fd, p, left);
        if (n < 0) {
            if (errno == EINTR) continue;
            g_conn_broken = 1;
            return -1;
        }
        if (n == 0) {
            g_conn_broken = 1;
            return -1;
        }
        p += n;
        left -= (size_t)n;
    }
    return 0;
}

struct stash_buf *stash_buf_acquire(void) {
    return stash_bufpool_get(g_bufpool);
}

void stash_buf_release(struct stash_buf *buf) {
    stash_bufpool_put(g_bufpool, buf);
}

/* OpenBSD has no sendfile(2). pread the object, write the socket in order.
 * pwrite(out_fd, ..., file_offset) is wrong: a socket is not a file. */
/* Set both socket buffers. On OpenBSD, setting SO_SNDBUF disables send
 * buffer autoscale, so the value must be the top of the range (sb_max,
 * 2 MiB), not a modest size that would freeze a long flow. */
int stash_sock_buffers(int fd, int bytes) {
    if (fd < 0 || bytes < 65536)
        return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bytes, sizeof bytes) != 0)
        return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof bytes) != 0)
        return -1;
    return 0;
}

int stash_tcp_nodelay(int fd, int on) {
    int v = on ? 1 : 0;
    if (fd < 0)
        return -1;
    if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &v, sizeof v) != 0)
        return -1;
    return 0;
}

int stash_sendfile(int out_fd, int in_fd, off_t offset, size_t count) {
    struct stash_buf *buf;
    off_t pos = offset;
    size_t remaining = count;
    int ret = 0;

    if (count == 0) return 0;
    /* Body is large writes. Nagle may coalesce; headers were sent with
     * TCP_NODELAY still on. net turns it back on if the connection is kept. */
    stash_tcp_nodelay(out_fd, 0);
    buf = stash_bufpool_get(g_bufpool);
    if (!buf) return -1;

    while (remaining > 0) {
        size_t chunk = remaining < buf->cap ? remaining : buf->cap;
        ssize_t n = pread(in_fd, buf->data, chunk, pos);
        if (n < 0) {
            if (errno == EINTR) continue;
            ret = -1;
            break;
        }
        if (n == 0) {
            ret = -1;
            break;
        }
        if (stash_write_full(out_fd, buf->data, (size_t)n) != 0) {
            ret = -1;
            break;
        }
        pos += n;
        remaining -= (size_t)n;
    }

    stash_bufpool_put(g_bufpool, buf);
    /* The header went out already: a short body breaks the connection. */
    if (ret != 0)
        g_conn_broken = 1;
    return ret;
}

/* Initialize global buffer pool */
int stash_io_init(size_t buf_size, size_t pool_count) {
    if (g_bufpool) return 0;
    g_bufpool = stash_bufpool_create(buf_size, pool_count);
    return g_bufpool ? 0 : -1;
}

int stash_pledge(const char *promises) {
    if (promises == NULL)
        return -1;
    return pledge(promises, NULL);
}

int stash_unveil(const char *path, const char *perms) {
    return unveil(path, perms);
}

void stash_io_fini(void) {
    if (g_bufpool) {
        stash_bufpool_destroy(g_bufpool);
        g_bufpool = NULL;
    }
}