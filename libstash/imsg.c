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
 * libstash - control imsg plus one SCM_RIGHTS fd
 * ISC License
 */

#include "stash.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

static int
read_full(int fd, void *buf, size_t n)
{
	unsigned char *p = buf;
	size_t got = 0;

	while (got < n) {
		ssize_t r = read(fd, p + got, n - got);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (r == 0)
			return -1;
		got += (size_t)r;
	}
	return 0;
}

static void
take_fds(struct msghdr *msg, int *gotfd)
{
	struct cmsghdr *c;

	for (c = CMSG_FIRSTHDR(msg); c != NULL; c = CMSG_NXTHDR(msg, c)) {
		int fds[8];
		int count, i;

		if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
			continue;
		if (c->cmsg_len < CMSG_LEN(sizeof(int)))
			continue;
		count = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
		if (count > 8)
			count = 8;
		if (count < 1)
			continue;
		memcpy(fds, CMSG_DATA(c), (size_t)count * sizeof(int));
		for (i = 0; i < count; i++) {
			if (*gotfd < 0)
				*gotfd = fds[i];
			else if (fds[i] != *gotfd)
				close(fds[i]);
		}
	}
}

int
stash_imsg_send(int sock, int type, const void *payload, size_t paylen, int pass_fd)
{
	unsigned char *frame;
	size_t total, off;
	int fd_sent = 0;
	uint32_t len;

	if (sock < 0 || paylen > STASH_IMSG_MAX - 1)
		return -1;
	if (paylen > 0 && payload == NULL)
		return -1;
	len = (uint32_t)(1 + paylen);
	total = 4 + (size_t)len;
	frame = malloc(total);
	if (frame == NULL)
		return -1;
	frame[0] = (unsigned char)((len >> 24) & 0xff);
	frame[1] = (unsigned char)((len >> 16) & 0xff);
	frame[2] = (unsigned char)((len >> 8) & 0xff);
	frame[3] = (unsigned char)(len & 0xff);
	frame[4] = (unsigned char)type;
	if (paylen > 0)
		memcpy(frame + 5, payload, paylen);

	off = 0;
	while (off < total) {
		struct iovec iov;
		struct msghdr msg;
		union {
			char buf[CMSG_SPACE(sizeof(int))];
			struct cmsghdr align;
		} cbuf;
		ssize_t n;

		memset(&msg, 0, sizeof(msg));
		iov.iov_base = frame + off;
		iov.iov_len = total - off;
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;
		if (pass_fd >= 0 && !fd_sent) {
			struct cmsghdr *cmsg;

			memset(&cbuf, 0, sizeof(cbuf));
			msg.msg_control = cbuf.buf;
			msg.msg_controllen = CMSG_SPACE(sizeof(int));
			cmsg = CMSG_FIRSTHDR(&msg);
			cmsg->cmsg_level = SOL_SOCKET;
			cmsg->cmsg_type = SCM_RIGHTS;
			cmsg->cmsg_len = CMSG_LEN(sizeof(int));
			memcpy(CMSG_DATA(cmsg), &pass_fd, sizeof(pass_fd));
			msg.msg_controllen = CMSG_LEN(sizeof(int));
		}
		n = sendmsg(sock, &msg, 0);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			free(frame);
			return -1;
		}
		if (n == 0) {
			free(frame);
			return -1;
		}
		off += (size_t)n;
		fd_sent = 1;
	}
	free(frame);
	return 0;
}

int
stash_imsg_recv(int sock, int *type, void *buf, size_t cap, size_t *paylen,
    int *passed_fd)
{
	unsigned char hdr[4];
	unsigned char *data = NULL;
	size_t hgot = 0;
	uint32_t len;
	int gotfd = -1;

	if (type == NULL || paylen == NULL || passed_fd == NULL)
		return -1;
	*passed_fd = -1;
	*paylen = 0;
	*type = 0;

	while (hgot < 4) {
		struct iovec iov;
		struct msghdr msg;
		union {
			char buf[CMSG_SPACE(sizeof(int))];
			struct cmsghdr align;
		} cbuf;
		ssize_t n;

		memset(&msg, 0, sizeof(msg));
		iov.iov_base = hdr + hgot;
		iov.iov_len = 4 - hgot;
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;
		if (hgot == 0) {
			memset(&cbuf, 0, sizeof(cbuf));
			msg.msg_control = cbuf.buf;
			msg.msg_controllen = sizeof(cbuf.buf);
		}
		n = recvmsg(sock, &msg, 0);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			if (gotfd >= 0)
				close(gotfd);
			return -1;
		}
		if (n == 0) {
			if (gotfd >= 0)
				close(gotfd);
			return hgot == 0 ? 0 : -1;
		}
		if (hgot == 0) {
			if (msg.msg_flags & MSG_CTRUNC) {
				if (gotfd >= 0)
					close(gotfd);
				return -1;
			}
			take_fds(&msg, &gotfd);
		}
		hgot += (size_t)n;
	}

	len = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
	    ((uint32_t)hdr[2] << 8) | (uint32_t)hdr[3];
	if (len < 1 || len > STASH_IMSG_MAX) {
		if (gotfd >= 0)
			close(gotfd);
		return -1;
	}
	data = malloc(len);
	if (data == NULL) {
		if (gotfd >= 0)
			close(gotfd);
		return -1;
	}
	if (read_full(sock, data, len) != 0) {
		free(data);
		if (gotfd >= 0)
			close(gotfd);
		return -1;
	}
	*type = data[0];
	*paylen = (size_t)len - 1;
	if (*paylen > cap) {
		free(data);
		if (gotfd >= 0)
			close(gotfd);
		return -1;
	}
	if (*paylen > 0) {
		if (buf == NULL) {
			free(data);
			if (gotfd >= 0)
				close(gotfd);
			return -1;
		}
		memcpy(buf, data + 1, *paylen);
	}
	free(data);
	*passed_fd = gotfd;
	return 1;
}

/* One byte at a time: a body that shared the first packet stays in the kernel. */
int
stash_read_http_headers(int fd, char *buf, size_t cap)
{
	size_t n = 0;

	if (fd < 0 || buf == NULL || cap < 5)
		return -1;
	while (n + 1 < cap) {
		ssize_t r;

		r = read(fd, buf + n, 1);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (r == 0)
			return -1;
		n++;
		if (n >= 4 && buf[n - 4] == '\r' && buf[n - 3] == '\n' &&
		    buf[n - 2] == '\r' && buf[n - 1] == '\n')
			return (int)n;
	}
	return -1;
}
