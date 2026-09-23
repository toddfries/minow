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
 * libstash - Object operations (storage process)
 * ISC License
 */

#include "stash.h"
#include "crc64_nvme.h"
#include "xxhash.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <errno.h>
#include <time.h>
#include <stdio.h>
#include <libgen.h>
#include <openssl/md5.h>

/* Internal: build paths */
static int stash_bucket_path(char *buf, size_t buf_len, const char *data_dir,
                             const char *bucket) {
    int n = snprintf(buf, buf_len, "%s/%s", data_dir, bucket);
    if (n < 0 || (size_t)n >= buf_len) return -1;
    return 0;
}

static int stash_multipart_path(char *buf, size_t buf_len, const char *data_dir,
                                const char *bucket, const char *key,
                                const char *upload_id, int part_number) {
    (void)key;
    int n = snprintf(buf, buf_len, "%s/%s/.multipart/%s/%d", data_dir, bucket, upload_id, part_number);
    if (n < 0 || (size_t)n >= buf_len) return -1;
    return 0;
}

/* Global config. data_dir is owned; cfg->data_dir may be ephemeral. */
static struct stash_config g_cfg = {0};
static char *g_data_dir_own;

static int
component_ok(const char *s)
{
    const unsigned char *p;

    if (s == NULL || s[0] == '\0' || strcmp(s, ".") == 0 || strcmp(s, "..") == 0)
        return 0;
    for (p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20 || *p == 0x7f || *p == '/' || *p == '\\')
            return 0;
    }
    return 1;
}

static int
bucket_ok(const char *bucket)
{
    return component_ok(bucket) && strlen(bucket) <= 255;
}

static int
key_ok(const char *key)
{
    char tmp[1024];
    char *p;
    size_t n;

    if (key == NULL || key[0] == '\0')
        return 0;
    n = strlen(key);
    if (n >= sizeof(tmp) || key[0] == '/')
        return 0;
    memcpy(tmp, key, n + 1);
    p = tmp;
    while (*p) {
        char *sl = strchr(p, '/');
        if (sl != NULL)
            *sl = '\0';
        if (!component_ok(p))
            return 0;
        if (sl == NULL)
            break;
        p = sl + 1;
        if (*p == '\0')
            return 0;
    }
    return 1;
}

static int
make_obj_path(char *buf, size_t buflen, const char *bucket, const char *key)
{
    int n;

    if (g_cfg.data_dir == NULL || !bucket_ok(bucket) || !key_ok(key))
        return -1;
    n = snprintf(buf, buflen, "%s/%s/%s", g_cfg.data_dir, bucket, key);
    if (n < 0 || (size_t)n >= buflen)
        return -1;
    return 0;
}

/* Create every directory above the final component. */
static int
mkdir_parents(const char *file_path)
{
    char tmp[1024];
    char *slash;
    char *p;
    size_t n;

    n = strlen(file_path);
    if (n == 0 || n >= sizeof(tmp))
        return -1;
    memcpy(tmp, file_path, n + 1);
    slash = strrchr(tmp, '/');
    if (slash == NULL)
        return 0;
    *slash = '\0';
    for (p = tmp + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(tmp, 0755) < 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    if (mkdir(tmp, 0755) < 0 && errno != EEXIST)
        return -1;
    return 0;
}

const char *
stash_data_dir(void)
{
    return g_cfg.data_dir;
}

int
stash_bucket_dir(char *buf, size_t buflen, const char *bucket)
{
    int n;

    if (buf == NULL || g_cfg.data_dir == NULL || !bucket_ok(bucket))
        return -1;
    n = snprintf(buf, buflen, "%s/%s", g_cfg.data_dir, bucket);
    if (n < 0 || (size_t)n >= buflen)
        return -1;
    return 0;
}

int
stash_init_args(const char *data_dir, size_t buf_size, size_t pool_count,
    int fsync_data)
{
    struct stash_config cfg;

    cfg.data_dir = data_dir;
    cfg.buf_size = buf_size;
    cfg.pool_count = pool_count;
    cfg.fsync_data = fsync_data;
    return stash_init(&cfg);
}

/* Initialize */
int stash_init(const struct stash_config *cfg) {
    char *owned;

    if (!cfg || !cfg->data_dir || cfg->data_dir[0] == '\0')
        return STASH_ERR_INVAL;
    if (cfg->buf_size == 0 || cfg->pool_count == 0)
        return STASH_ERR_INVAL;
    owned = strdup(cfg->data_dir);
    if (owned == NULL)
        return STASH_ERR_NOMEM;
    free(g_data_dir_own);
    g_data_dir_own = owned;
    g_cfg = *cfg;
    g_cfg.data_dir = g_data_dir_own;

    if (stash_io_init(cfg->buf_size, cfg->pool_count) != 0)
        return STASH_ERR_NOMEM;
    if (mkdir(g_data_dir_own, 0755) < 0 && errno != EEXIST)
        return STASH_ERR_IO;
    return STASH_OK;
}

void stash_fini(void) {
    stash_io_fini();
    free(g_data_dir_own);
    g_data_dir_own = NULL;
    g_cfg.data_dir = NULL;
}

/* PUT object from file descriptor. Reads exactly meta->size bytes. */
int stash_put_fd(const char *bucket, const char *key, int fd,
                 struct stash_meta *meta) {
    char obj_path[1024];
    char tmp_path[1100];
    char meta_path[1100];
    char meta_tmp[1100];
    struct stash_buf *buf = NULL;
    struct stash_meta m;
    uint64_t crc = CRC64_NVME_INIT;
    uint64_t total = 0;
    uint64_t xxh_lo = 0, xxh_hi = 0;
    XXH3_state_t xstate;
    MD5_CTX md5;
    unsigned char dig[MD5_DIGEST_LENGTH];
    int out_fd = -1;
    int meta_fd = -1;
    int rc = STASH_ERR_IO;
    int n;
    static unsigned seq;

    if (fd < 0 || meta == NULL)
        return STASH_ERR_INVAL;
    if (make_obj_path(obj_path, sizeof(obj_path), bucket, key) != 0)
        return STASH_ERR_INVAL;
    if (mkdir_parents(obj_path) != 0)
        return STASH_ERR_IO;

    n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d.%u", obj_path,
        (int)getpid(), seq++);
    if (n < 0 || (size_t)n >= sizeof(tmp_path))
        return STASH_ERR_INVAL;
    n = snprintf(meta_path, sizeof(meta_path), "%s.meta", obj_path);
    if (n < 0 || (size_t)n >= sizeof(meta_path))
        return STASH_ERR_INVAL;
    n = snprintf(meta_tmp, sizeof(meta_tmp), "%s.meta.tmp.%d.%u", obj_path,
        (int)getpid(), seq++);
    if (n < 0 || (size_t)n >= sizeof(meta_tmp))
        return STASH_ERR_INVAL;

    out_fd = open(tmp_path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (out_fd < 0)
        return STASH_ERR_IO;
    buf = stash_buf_acquire();
    if (buf == NULL || buf->cap == 0) {
        rc = STASH_ERR_NOMEM;
        goto out;
    }

    XXH3_128bits_reset(&xstate);
    MD5_Init(&md5);
    while (total < meta->size) {
        size_t chunk;
        ssize_t got;

        chunk = buf->cap;
        if ((uint64_t)chunk > meta->size - total)
            chunk = (size_t)(meta->size - total);
        got = read(fd, buf->data, chunk);
        if (got < 0) {
            if (errno == EINTR)
                continue;
            rc = STASH_ERR_IO;
            goto out;
        }
        if (got == 0) {
            rc = STASH_ERR_IO;
            goto out;
        }
        if (stash_pwrite_full(out_fd, buf->data, (size_t)got, (off_t)total) != 0) {
            rc = STASH_ERR_IO;
            goto out;
        }
        crc = crc64_nvme_update(crc, buf->data, (size_t)got);
        XXH3_128bits_update(&xstate, buf->data, (size_t)got);
        MD5_Update(&md5, buf->data, (size_t)got);
        total += (uint64_t)got;
    }
    stash_buf_release(buf);
    buf = NULL;

    if (g_cfg.fsync_data)
        fsync(out_fd);
    close(out_fd);
    out_fd = -1;

    m = *meta;
    if (m.mtime == 0)
        m.mtime = (uint64_t)time(NULL);
    m.size = total;
    MD5_Final(dig, &md5);
    memcpy(m.etag, dig, MD5_DIGEST_LENGTH);
    m.etag_len = MD5_DIGEST_LENGTH;
    XXH3_128bits_digest(&xstate, &xxh_lo, &xxh_hi);
    m.crc64 = crc ^ CRC64_NVME_XOR;
    m.xxh3_lo = xxh_lo;
    m.xxh3_hi = xxh_hi;

    meta_fd = open(meta_tmp, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (meta_fd < 0)
        goto out;
    if (stash_meta_write(meta_fd, key, &m) != 0)
        goto out;
    if (g_cfg.fsync_data)
        fsync(meta_fd);
    close(meta_fd);
    meta_fd = -1;

    if (rename(tmp_path, obj_path) != 0)
        goto out;
    tmp_path[0] = '\0';
    if (rename(meta_tmp, meta_path) != 0) {
        unlink(obj_path);
        goto out;
    }
    meta_tmp[0] = '\0';
    *meta = m;
    return STASH_OK;

out:
    if (buf != NULL)
        stash_buf_release(buf);
    if (out_fd >= 0)
        close(out_fd);
    if (meta_fd >= 0)
        close(meta_fd);
    if (tmp_path[0] != '\0')
        unlink(tmp_path);
    if (meta_tmp[0] != '\0')
        unlink(meta_tmp);
    return rc;
}

/* GET object to file descriptor (sendfile) */
int stash_get_sendfile(int out_fd, const char *bucket, const char *key,
                       off_t offset, size_t len) {
    char obj_path[1024];
    struct stat st;
    int in_fd;
    int rc;

    if (out_fd < 0) return STASH_ERR_INVAL;
    if (make_obj_path(obj_path, sizeof(obj_path), bucket, key) != 0)
        return STASH_ERR_INVAL;

    in_fd = open(obj_path, O_RDONLY | O_CLOEXEC);
    if (in_fd < 0) return STASH_ERR_NOTFOUND;
    if (fstat(in_fd, &st) != 0) {
        close(in_fd);
        return STASH_ERR_IO;
    }
    if (offset < 0 || (uint64_t)offset > (uint64_t)st.st_size) {
        close(in_fd);
        return STASH_ERR_INVAL;
    }
    if (len == 0)
        len = (size_t)((uint64_t)st.st_size - (uint64_t)offset);
    else if ((uint64_t)offset + (uint64_t)len > (uint64_t)st.st_size) {
        close(in_fd);
        return STASH_ERR_INVAL;
    }

    rc = stash_sendfile(out_fd, in_fd, offset, len);
    close(in_fd);
    return rc == 0 ? STASH_OK : STASH_ERR_IO;
}

/* HEAD object */
int stash_head(const char *bucket, const char *key, struct stash_meta *meta) {
    char obj_path[1024];
    char meta_path[1100];
    int n;

    int fd;
    char *key_out = NULL;
    int rc;

    if (!meta) return STASH_ERR_INVAL;
    if (make_obj_path(obj_path, sizeof(obj_path), bucket, key) != 0)
        return STASH_ERR_INVAL;
    n = snprintf(meta_path, sizeof(meta_path), "%s.meta", obj_path);
    if (n < 0 || (size_t)n >= sizeof(meta_path))
        return STASH_ERR_INVAL;

    fd = open(meta_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return STASH_ERR_NOTFOUND;

    rc = stash_meta_read(fd, &key_out, meta);
    if (key_out) free(key_out);
    close(fd);
    return rc == 0 ? STASH_OK : STASH_ERR_IO;
}

/* DELETE object */
int stash_delete(const char *bucket, const char *key) {
    char obj_path[1024];
    char meta_path[1100];
    struct stat st;
    int n;

    if (make_obj_path(obj_path, sizeof(obj_path), bucket, key) != 0)
        return STASH_ERR_INVAL;
    if (lstat(obj_path, &st) != 0)
        return STASH_ERR_NOTFOUND;
    n = snprintf(meta_path, sizeof(meta_path), "%s.meta", obj_path);
    if (n < 0 || (size_t)n >= sizeof(meta_path))
        return STASH_ERR_INVAL;
    unlink(meta_path);
    if (unlink(obj_path) != 0 && errno != ENOENT)
        return STASH_ERR_IO;
    return STASH_OK;
}

/* List objects with prefix */
int stash_list_prefix(const char *bucket, const char *prefix,
                      const char *delimiter, size_t max_keys,
                      const char *continuation_token,
                      char ***keys, char ***prefixes, size_t *count,
                      char **next_token) {
    (void)delimiter;
    if (!bucket) return STASH_ERR_INVAL;
    
    char bucket_path[1024];
    stash_bucket_path(bucket_path, sizeof(bucket_path), g_cfg.data_dir, bucket);
    
    DIR *dir = opendir(bucket_path);
    if (!dir) return STASH_ERR_NOTFOUND;
    
    size_t capacity = 64;
    *keys = calloc(capacity, sizeof(char*));
    *prefixes = calloc(capacity, sizeof(char*));
    *count = 0;
    *next_token = NULL;
    
    struct dirent *ent;
    int skip = continuation_token ? atoi(continuation_token) : 0;
    int seen = 0;
    
    while ((ent = readdir(dir)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        if (strstr(ent->d_name, ".meta") || strstr(ent->d_name, ".tmp.")) continue;
        
        if (prefix && strncmp(ent->d_name, prefix, strlen(prefix)) != 0) continue;
        
        if (seen++ < skip) continue;
        
        if (*count >= max_keys) {
            *next_token = malloc(32);
            snprintf(*next_token, 32, "%zu", (size_t)skip + max_keys);
            break;
        }
        
        if (*count >= capacity) {
            capacity *= 2;
            *keys = realloc(*keys, capacity * sizeof(char*));
            *prefixes = realloc(*prefixes, capacity * sizeof(char*));
        }
        
        (*keys)[*count] = strdup(ent->d_name);
        (*prefixes)[*count] = NULL;  /* CommonPrefixes not implemented yet */
        (*count)++;
    }
    
    closedir(dir);
    return STASH_OK;
}

/* Multipart operations */
int stash_multipart_init(const char *bucket, const char *key, char **upload_id) {
    (void)key;
    /* Generate upload ID */
    *upload_id = malloc(64);
    snprintf(*upload_id, 64, "upload-%d-%lld", getpid(), (long long)time(NULL));
    
    /* Create multipart directory */
    char mp_dir[1024];
    snprintf(mp_dir, sizeof(mp_dir), "%s/%s/.multipart/%s", g_cfg.data_dir, bucket, *upload_id);
    mkdir(mp_dir, 0755);
    
    return STASH_OK;
}

int stash_multipart_put_part(const char *bucket, const char *key,
                             const char *upload_id, int part_number, int fd,
                             const struct stash_meta *meta) {
    (void)key;
    (void)meta;
    char part_path[1024];
    stash_multipart_path(part_path, sizeof(part_path), g_cfg.data_dir, bucket, key, upload_id, part_number);
    
    /* Create parent directory */
    char *dir = dirname(strdup(part_path));
    mkdir(dir, 0755);
    free(dir);
    
    int out_fd = open(part_path, O_RDWR | O_CREAT | O_EXCL, 0644);
    if (out_fd < 0) return STASH_ERR_IO;
    
    struct stash_buf *buf = stash_buf_acquire();
    if (!buf) {
        close(out_fd);
        return STASH_ERR_NOMEM;
    }
    
    while (1) {
        ssize_t n = read(fd, buf->data, buf->cap);
        if (n <= 0) break;
        if (stash_pwrite_full(out_fd, buf->data, n, 0) != 0) {
            stash_buf_release(buf);
            close(out_fd);
            return STASH_ERR_IO;
        }
    }
    
    stash_buf_release(buf);
    close(out_fd);
    return STASH_OK;
}

int stash_multipart_complete(const char *bucket, const char *key,
                             const char *upload_id, int part_count,
                             const int *part_numbers,
                             const char **part_etags) {
    (void)part_etags;
    /* Concatenate parts */
    char obj_path[1024];
    snprintf(obj_path, sizeof(obj_path), "%s/%s/%s", g_cfg.data_dir, bucket, key);
    
    char tmp_path[1024];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", obj_path, getpid());
    
    int out_fd = open(tmp_path, O_RDWR | O_CREAT | O_EXCL, 0644);
    if (out_fd < 0) return STASH_ERR_IO;
    
    struct stash_buf *buf = stash_buf_acquire();
    if (!buf) {
        close(out_fd);
        return STASH_ERR_NOMEM;
    }
    
    off_t offset = 0;
    for (int i = 0; i < part_count; i++) {
        char part_path[1024];
        stash_multipart_path(part_path, sizeof(part_path), g_cfg.data_dir, bucket, key, upload_id, part_numbers[i]);
        
        int in_fd = open(part_path, O_RDONLY);
        if (in_fd < 0) {
            stash_buf_release(buf);
            close(out_fd);
            unlink(tmp_path);
            return STASH_ERR_NOTFOUND;
        }
        
        while (1) {
            ssize_t n = read(in_fd, buf->data, buf->cap);
            if (n <= 0) break;
            if (stash_pwrite_full(out_fd, buf->data, n, offset) != 0) {
                stash_buf_release(buf);
                close(in_fd);
                close(out_fd);
                unlink(tmp_path);
                return STASH_ERR_IO;
            }
            offset += n;
        }
        close(in_fd);
    }
    
    stash_buf_release(buf);
    
    if (g_cfg.fsync_data) fsync(out_fd);
    close(out_fd);
    
    if (rename(tmp_path, obj_path) != 0) {
        unlink(tmp_path);
        return STASH_ERR_IO;
    }
    
    /* Clean up multipart directory */
    char mp_dir[1024];
    snprintf(mp_dir, sizeof(mp_dir), "%s/%s/.multipart/%s", g_cfg.data_dir, bucket, upload_id);
    // TODO: remove parts and directory
    
    return STASH_OK;
}

int stash_multipart_abort(const char *bucket, const char *key,
                          const char *upload_id) {
    (void)key;
    char mp_dir[1024];
    snprintf(mp_dir, sizeof(mp_dir), "%s/%s/.multipart/%s", g_cfg.data_dir, bucket, upload_id);
    // TODO: remove parts and directory
    return STASH_OK;
}