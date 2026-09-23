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

/* Global config */
static struct stash_config g_cfg = {0};

/* Initialize */
int stash_init(const struct stash_config *cfg) {
    if (!cfg || !cfg->data_dir) return STASH_ERR_INVAL;
    g_cfg = *cfg;
    
    /* Initialize buffer pool */
    if (stash_io_init(cfg->buf_size, cfg->pool_count) != 0) {
        return STASH_ERR_NOMEM;
    }
    
    /* Create data directory */
    mkdir(cfg->data_dir, 0755);
    
    return STASH_OK;
}

void stash_fini(void) {
    stash_io_fini();
}

/* PUT object from file descriptor */
int stash_put_fd(const char *bucket, const char *key, int fd,
                 const struct stash_meta *meta) {
    if (!bucket || !key || fd < 0 || !meta) return STASH_ERR_INVAL;
    
    char obj_path[1024];
    snprintf(obj_path, sizeof(obj_path), "%s/%s/%s", g_cfg.data_dir, bucket, key);
    
    /* Create bucket directory */
    char bucket_path[1024];
    stash_bucket_path(bucket_path, sizeof(bucket_path), g_cfg.data_dir, bucket);
    mkdir(bucket_path, 0755);
    
    /* Write to temp file first */
    char tmp_path[1024];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", obj_path, getpid());
    
    int out_fd = open(tmp_path, O_RDWR | O_CREAT | O_EXCL, 0644);
    if (out_fd < 0) return STASH_ERR_IO;
    
    struct stash_buf *buf = stash_bufpool_get(NULL);
    if (!buf) {
        close(out_fd);
        unlink(tmp_path);
        return STASH_ERR_NOMEM;
    }
    
    uint64_t crc = CRC64_NVME_INIT;
    XXH3_state_t xstate;
    XXH3_128bits_reset(&xstate);
    size_t total = 0;
    
    while (1) {
        ssize_t n = read(fd, buf->data, buf->cap);
        if (n < 0) {
            if (errno == EINTR) continue;
            stash_bufpool_put(NULL, buf);
            close(out_fd);
            unlink(tmp_path);
            return STASH_ERR_IO;
        }
        if (n == 0) break;
        
        if (stash_pwrite_full(out_fd, buf->data, n, total) != 0) {
            stash_bufpool_put(NULL, buf);
            close(out_fd);
            unlink(tmp_path);
            return STASH_ERR_IO;
        }
        
        crc = crc64_nvme_update(crc, buf->data, n);
        XXH3_128bits_update(&xstate, buf->data, n);
        total += n;
    }
    
    stash_bufpool_put(NULL, buf);
    
    if (g_cfg.fsync_data) {
        fsync(out_fd);
    }
    close(out_fd);
    
    /* Verify size matches */
    if (total != meta->size) {
        unlink(tmp_path);
        return STASH_ERR_IO;
    }
    
    /* Rename temp to final */
    if (rename(tmp_path, obj_path) != 0) {
        unlink(tmp_path);
        return STASH_ERR_IO;
    }
    
    /* Write metadata file */
    char meta_path[1024];
    snprintf(meta_path, sizeof(meta_path), "%s.meta", obj_path);
    int meta_fd = open(meta_path, O_RDWR | O_CREAT | O_EXCL, 0644);
    if (meta_fd < 0) {
        unlink(obj_path);
        return STASH_ERR_IO;
    }
    
    struct stash_meta m = *meta;
    uint64_t xxh_lo = 0, xxh_hi = 0;
    XXH3_128bits_digest(&xstate, &xxh_lo, &xxh_hi);
    m.crc64 = crc ^ CRC64_NVME_XOR; /* once, after every byte */
    m.xxh3_lo = xxh_lo;
    m.xxh3_hi = xxh_hi;
    
    if (stash_meta_write(meta_fd, key, &m) != 0) {
        close(meta_fd);
        unlink(meta_path);
        unlink(obj_path);
        return STASH_ERR_IO;
    }
    
    if (g_cfg.fsync_data) {
        fsync(meta_fd);
    }
    close(meta_fd);
    
    return STASH_OK;
}

/* GET object to file descriptor (sendfile) */
int stash_get_sendfile(int out_fd, const char *bucket, const char *key,
                       off_t offset, size_t len) {
    if (!bucket || !key || out_fd < 0) return STASH_ERR_INVAL;
    
    char obj_path[1024];
    snprintf(obj_path, sizeof(obj_path), "%s/%s/%s", g_cfg.data_dir, bucket, key);
    
    int in_fd = open(obj_path, O_RDONLY);
    if (in_fd < 0) return STASH_ERR_NOTFOUND;
    
    /* If len == 0, send entire file from offset */
    if (len == 0) {
        struct stat st;
        if (fstat(in_fd, &st) == 0) {
            len = st.st_size - offset;
        }
    }
    
    int rc = stash_sendfile(out_fd, in_fd, offset, len);
    close(in_fd);
    return rc;
}

/* HEAD object */
int stash_head(const char *bucket, const char *key, struct stash_meta *meta) {
    if (!bucket || !key || !meta) return STASH_ERR_INVAL;
    
    char meta_path[1024];
    snprintf(meta_path, sizeof(meta_path), "%s/%s/%s.meta", g_cfg.data_dir, bucket, key);
    
    int fd = open(meta_path, O_RDONLY);
    if (fd < 0) return STASH_ERR_NOTFOUND;
    
    char *key_out = NULL;
    int rc = stash_meta_read(fd, &key_out, meta);
    if (key_out) free(key_out);
    close(fd);
    return rc == 0 ? STASH_OK : STASH_ERR_IO;
}

/* DELETE object */
int stash_delete(const char *bucket, const char *key) {
    if (!bucket || !key) return STASH_ERR_INVAL;
    
    char obj_path[1024];
    snprintf(obj_path, sizeof(obj_path), "%s/%s/%s", g_cfg.data_dir, bucket, key);
    
    char meta_path[1024];
    snprintf(meta_path, sizeof(meta_path), "%s.meta", obj_path);
    
    unlink(meta_path);
    unlink(obj_path);
    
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
    
    struct stash_buf *buf = stash_bufpool_get(NULL);
    if (!buf) {
        close(out_fd);
        return STASH_ERR_NOMEM;
    }
    
    while (1) {
        ssize_t n = read(fd, buf->data, buf->cap);
        if (n <= 0) break;
        if (stash_pwrite_full(out_fd, buf->data, n, 0) != 0) {
            stash_bufpool_put(NULL, buf);
            close(out_fd);
            return STASH_ERR_IO;
        }
    }
    
    stash_bufpool_put(NULL, buf);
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
    
    struct stash_buf *buf = stash_bufpool_get(NULL);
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
            stash_bufpool_put(NULL, buf);
            close(out_fd);
            unlink(tmp_path);
            return STASH_ERR_NOTFOUND;
        }
        
        while (1) {
            ssize_t n = read(in_fd, buf->data, buf->cap);
            if (n <= 0) break;
            if (stash_pwrite_full(out_fd, buf->data, n, offset) != 0) {
                stash_bufpool_put(NULL, buf);
                close(in_fd);
                close(out_fd);
                unlink(tmp_path);
                return STASH_ERR_IO;
            }
            offset += n;
        }
        close(in_fd);
    }
    
    stash_bufpool_put(NULL, buf);
    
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