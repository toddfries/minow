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
#include <sys/uio.h>
#include <errno.h>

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

/* sendfile is not available on OpenBSD; use read/write loop with buffer pool */
int stash_sendfile(int out_fd, int in_fd, off_t offset, size_t count) {
    struct stash_buf *buf = stash_bufpool_get(g_bufpool);
    if (!buf) return -1;
    
    off_t pos = offset;
    size_t remaining = count;
    int ret = 0;
    
    while (remaining > 0) {
        size_t chunk = remaining < buf->cap ? remaining : buf->cap;
        ssize_t n = pread(in_fd, buf->data, chunk, pos);
        if (n <= 0) {
            ret = -1;
            break;
        }
        if (stash_pwrite_full(out_fd, buf->data, n, pos) != 0) {
            ret = -1;
            break;
        }
        pos += n;
        remaining -= n;
    }
    
    stash_bufpool_put(g_bufpool, buf);
    return ret;
}

/* Initialize global buffer pool */
int stash_io_init(size_t buf_size, size_t pool_count) {
    if (g_bufpool) return 0;
    g_bufpool = stash_bufpool_create(buf_size, pool_count);
    return g_bufpool ? 0 : -1;
}

void stash_io_fini(void) {
    if (g_bufpool) {
        stash_bufpool_destroy(g_bufpool);
        g_bufpool = NULL;
    }
}