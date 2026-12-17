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
#include "objv2.h"
#include "catalog.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <errno.h>
#include <time.h>
#include <sys/file.h>
#include <stdio.h>
#include <strings.h>
#include <libgen.h>
#include <openssl/md5.h>
#include <openssl/sha.h>

static __thread char place_rel[64];

static int
id_token(const char *s, const char **end)
{
    if (s == NULL || *s < '1' || *s > '9')
        return 0;
    s++;
    while (*s >= '0' && *s <= '9')
        s++;
    *end = s;
    return 1;
}

static int
place_ok(const char *rel)
{
    const char *e;

    if (rel == NULL || rel[0] == '\0')
        return 1;
    if (!id_token(rel, &e) || *e != '/')
        return 0;
    if (!id_token(e + 1, &e) || *e != '/')
        return 0;
    if (!id_token(e + 1, &e) || *e != '\0')
        return 0;
    return 1;
}

void
stash_place_set(const char *rel)
{
    place_rel[0] = '\0';
    if (rel == NULL || rel[0] == '\0' || !place_ok(rel))
        return;
    if (strlen(rel) >= sizeof place_rel)
        return;
    memcpy(place_rel, rel, strlen(rel) + 1);
}

const char *
stash_place_get(void)
{
    return place_rel;
}

static int
all_digits(const char *s)
{
    if (s == NULL || *s < '1' || *s > '9')
        return 0;
    s++;
    while (*s >= '0' && *s <= '9')
        s++;
    return *s == '\0';
}

/* index 0 is <disk>/dbs or <disk>/buckets. Later indexes walk
 * <disk>/<tid>/<sub>/<store> in readdir order. */
static int
store_dir_at(const char *disk, int index, int catalog, char *dir, size_t dsz,
    char *rel, size_t rsz)
{
    DIR *td, *sd, *od;
    struct dirent *te, *se, *oe;
    int n = 0;
    char tpath[1100], spath[1100];

    if (disk == NULL || dir == NULL || rel == NULL || index < 0)
        return -1;
    if (index == 0) {
        int k = snprintf(dir, dsz, catalog ? "%s/dbs" : "%s/buckets", disk);
        if (k < 0 || (size_t)k >= dsz)
            return -1;
        rel[0] = '\0';
        return 0;
    }
    td = opendir(disk);
    if (td == NULL)
        return -1;
    while ((te = readdir(td)) != NULL) {
        if (!all_digits(te->d_name))
            continue;
        if (snprintf(tpath, sizeof tpath, "%s/%s", disk, te->d_name) >=
            (int)sizeof tpath)
            continue;
        sd = opendir(tpath);
        if (sd == NULL)
            continue;
        while ((se = readdir(sd)) != NULL) {
            if (!all_digits(se->d_name))
                continue;
            if (snprintf(spath, sizeof spath, "%s/%s", tpath, se->d_name) >=
                (int)sizeof spath)
                continue;
            od = opendir(spath);
            if (od == NULL)
                continue;
            while ((oe = readdir(od)) != NULL) {
                int k;

                if (!all_digits(oe->d_name))
                    continue;
                n++;
                if (n != index)
                    continue;
                if (catalog)
                    k = snprintf(dir, dsz, "%s/%s-dbs", spath, oe->d_name);
                else
                    k = snprintf(dir, dsz, "%s/%s", spath, oe->d_name);
                if (k < 0 || (size_t)k >= dsz ||
                    snprintf(rel, rsz, "%s/%s/%s", te->d_name, se->d_name,
                    oe->d_name) >= (int)rsz) {
                    closedir(od);
                    closedir(sd);
                    closedir(td);
                    return -1;
                }
                closedir(od);
                closedir(sd);
                closedir(td);
                return 0;
            }
            closedir(od);
        }
        closedir(sd);
    }
    closedir(td);
    return -1;
}

int
stash_dbdir_at(const char *disk, int index, char *dir, size_t dsz,
    char *rel, size_t rsz)
{
    return store_dir_at(disk, index, 1, dir, dsz, rel, rsz);
}

int
stash_bucketdir_at(const char *disk, int index, char *dir, size_t dsz,
    char *rel, size_t rsz)
{
    return store_dir_at(disk, index, 0, dir, dsz, rel, rsz);
}

/* Internal: build paths */
static int stash_multipart_path(char *buf, size_t buf_len, const char *data_dir,
                                const char *bucket, const char *key,
                                const char *upload_id, int part_number) {
    char base[1024];
    int n;

    (void)key;
    if (stash_bucket_path(base, sizeof base, data_dir, bucket) != 0)
        return -1;
    n = snprintf(buf, buf_len, "%s/.multipart/%s/%d",
        base, upload_id, part_number);
    if (n < 0 || (size_t)n >= buf_len) return -1;
    return 0;
}

/* Global config. data_dir is owned; cfg->data_dir may be ephemeral. */
static struct stash_config g_cfg = {0};

/* Durability helpers. Every object lands as: fsync the temp file,
 * rename it into place, fsync the containing directory, and only then
 * does the caller send its reply. With fsync_data off all three are
 * skipped together (the operator chose speed over durability).
 *
 * STASH_FS_TRACE=<file> (regress only) appends one line per step:
 * "fsync <path>", "rename <from> <to>", "dirsync <dir>", and reply.c
 * adds "reply <status>", so a test can prove the order. */
int stash_fs_trace_fd = -1;
/* STASH_TEST_RENAME_DELAY_MS (regress only): sleep after the bytes and
 * the catalog are synced and before the new name is published, so a
 * test can show readers do not observe a torn object. */
static unsigned g_test_rename_delay_ms;

void
stash_fs_trace(const char *ev, const char *a, const char *b)
{
    char line[2600];
    int n;

    if (stash_fs_trace_fd < 0)
        return;
    n = snprintf(line, sizeof line, "%d %s %s%s%s\n", (int)getpid(), ev,
        a != NULL ? a : "", b != NULL ? " " : "", b != NULL ? b : "");
    if (n > 0 && (size_t)n < sizeof line)
        (void)write(stash_fs_trace_fd, line, (size_t)n);
}

static int
fs_fsync(int fd, const char *path)
{
    if (!g_cfg.fsync_data)
        return 0;
    stash_fs_trace("fsync", path, NULL);
    if (fsync(fd) != 0 && errno != EINVAL)
        return -1;
    return 0;
}

/* fsync the directory that holds file_path. */
static int
fs_dirsync(const char *file_path)
{
    char dir[1024];
    const char *slash;
    size_t n;
    int fd, rc;

    if (!g_cfg.fsync_data)
        return 0;
    slash = strrchr(file_path, '/');
    if (slash == NULL) {
        dir[0] = '.';
        dir[1] = '\0';
    } else {
        n = (size_t)(slash - file_path);
        if (n == 0)
            n = 1;
        if (n >= sizeof dir)
            return -1;
        memcpy(dir, file_path, n);
        dir[n] = '\0';
    }
    fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    stash_fs_trace("dirsync", dir, NULL);
    rc = fsync(fd);
    /* Some filesystems refuse fsync on a directory; that is not a
     * failure of the write itself. */
    if (rc != 0 && (errno == EINVAL || errno == EBADF))
        rc = 0;
    close(fd);
    return rc;
}

static int
fs_rename(const char *from, const char *to)
{
    if (rename(from, to) != 0)
        return -1;
    stash_fs_trace("rename", from, to);
    return 0;
}
static char *g_data_dir_own;
static char *g_disk[2];
static int g_ndisks;

static int
disk_index(const char *key)
{
    unsigned h = 2166136261u;
    const unsigned char *p;

    if (g_ndisks < 2 || key == NULL)
        return 0;
    for (p = (const unsigned char *)key; *p; p++)
        h = (h ^ *p) * 16777619u;
    return (int)(h % (unsigned)g_ndisks);
}

/* A few hundred megabytes of dirty data is enough. Past that, sync
 * so the rest of the machine is not pushed into swap. */
#define STASH_PACE ((off_t)64 * 1024 * 1024)

void
stash_pace_dirty(int fd, off_t *mark, off_t now)
{
    if (mark == NULL || fd < 0)
        return;
    if (now - *mark < STASH_PACE)
        return;
    if (fsync(fd) == 0) {
        off_t prev = *mark;

        *mark = now;
        stash_forget_read(fd, prev, now);
    }
}

void
stash_forget_read(int fd, off_t start, off_t end)
{
    long pg;
    off_t a, b;
    void *p;
    size_t len;

    if (fd < 0 || end <= start)
        return;
    pg = sysconf(_SC_PAGESIZE);
    if (pg <= 0)
        pg = 4096;
    a = start & ~((off_t)pg - 1);
    b = end & ~((off_t)pg - 1);
    if (b <= a)
        return;
    len = (size_t)(b - a);
    p = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, a);
    if (p == MAP_FAILED)
        return;
    (void)madvise(p, len, MADV_DONTNEED);
    munmap(p, len);
}

static const char *
disk_of(int i)
{
    if (i < 0 || i >= g_ndisks || g_disk[i] == NULL)
        return g_cfg.data_dir;
    return g_disk[i];
}

int
stash_bucket_path(char *buf, size_t n, const char *disk, const char *bucket)
{
    int k;

    if (buf == NULL || disk == NULL || bucket == NULL)
        return -1;
    if (place_rel[0] != '\0')
        k = snprintf(buf, n, "%s/%s/%s", disk, place_rel, bucket);
    else
        k = snprintf(buf, n, "%s/buckets/%s", disk, bucket);
    if (k < 0 || (size_t)k >= n)
        return -1;
    return 0;
}

int
stash_object_path(char *buf, size_t n, const char *disk, const char *bucket,
    const char *key)
{
    int k;

    if (buf == NULL || disk == NULL || bucket == NULL || key == NULL)
        return -1;
    if (place_rel[0] != '\0')
        k = snprintf(buf, n, "%s/%s/%s/%s", disk, place_rel, bucket, key);
    else
        k = snprintf(buf, n, "%s/buckets/%s/%s", disk, bucket, key);
    if (k < 0 || (size_t)k >= n)
        return -1;
    return 0;
}

int
stash_catalog_path(char *buf, size_t n, const char *disk, const char *bucket)
{
    int k;

    if (buf == NULL || disk == NULL || bucket == NULL)
        return -1;
    if (place_rel[0] != '\0')
        k = snprintf(buf, n, "%s/%s-dbs/%s.db", disk, place_rel, bucket);
    else
        k = snprintf(buf, n, "%s/dbs/%s.db", disk, bucket);
    if (k < 0 || (size_t)k >= n)
        return -1;
    return 0;
}

/* buckets/ holds bucket directories. dbs/ holds one sqlite file per bucket.
 * A bucket named foo.db is buckets/foo.db and dbs/foo.db.db. */
static int
ensure_layout(const char *disk)
{
    char path[1100];
    int k;

    k = snprintf(path, sizeof path, "%s/buckets", disk);
    if (k < 0 || (size_t)k >= sizeof path)
        return -1;
    if (mkdir(path, 0755) < 0 && errno != EEXIST)
        return -1;
    k = snprintf(path, sizeof path, "%s/dbs", disk);
    if (k < 0 || (size_t)k >= sizeof path)
        return -1;
    if (mkdir(path, 0755) < 0 && errno != EEXIST)
        return -1;
    return 0;
}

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

/* Final component only. Object "a" uses a.meta; temps are a.tmp.pid.seq.
 * A key that collides with those names is refused on write. GET/DELETE
 * of a name that already exists still go through key_ok / find_obj_path. */
static int
key_reserved(const char *key)
{
    const char *base;
    size_t n;

    if (key == NULL)
        return 1;
    base = strrchr(key, '/');
    base = base ? base + 1 : key;
    n = strlen(base);
    /* Case-insensitive: on a case-folding filesystem (msdosfs, an
     * NFS export of one) a.META is the same file as a.meta. */
    if (n >= 5 && strncasecmp(base + n - 5, ".meta", 5) == 0)
        return 1;
    for (; *base != '\0'; base++) {
        if (strncasecmp(base, ".tmp.", 5) == 0)
            return 1;
    }
    return 0;
}

static int
key_writable(const char *key)
{
    return key_ok(key) && !key_reserved(key);
}

static void
md5_hex(const unsigned char d[MD5_DIGEST_LENGTH], char out[33])
{
    static const char hexd[] = "0123456789abcdef";
    int i;

    for (i = 0; i < MD5_DIGEST_LENGTH; i++) {
        out[i * 2] = hexd[d[i] >> 4];
        out[i * 2 + 1] = hexd[d[i] & 0xf];
    }
    out[32] = '\0';
}

/* Upload ids come from the client's query string and become a directory
 * name under .multipart/. Only the characters objd itself generates. */
static int
upload_id_ok(const char *id)
{
    const unsigned char *p;

    if (id == NULL || id[0] == '\0' || strlen(id) > 128)
        return 0;
    for (p = (const unsigned char *)id; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
            (*p >= '0' && *p <= '9') || *p == '-' || *p == '_'))
            return 0;
    }
    return 1;
}

static int
make_obj_path(char *buf, size_t buflen, const char *bucket, const char *key)
{
    if (g_cfg.data_dir == NULL || !bucket_ok(bucket) || !key_writable(key))
        return -1;
    return stash_object_path(buf, buflen, disk_of(disk_index(key)),
        bucket, key);
}

static int mkdir_parents(const char *file_path);

static int
find_obj_path(char *buf, size_t buflen, const char *bucket, const char *key)
{
    int nd = g_ndisks > 0 ? g_ndisks : 1;
    int primary = disk_index(key);
    int i;

    if (g_cfg.data_dir == NULL || !bucket_ok(bucket) || !key_ok(key))
        return -1;
    for (i = 0; i < nd; i++) {
        struct stat st;
        int d = (primary + i) % nd;
        if (stash_object_path(buf, buflen, disk_of(d), bucket, key) != 0)
            return -1;
        if (lstat(buf, &st) == 0 && S_ISREG(st.st_mode))
            return 0;
    }
    return -1;
}

/* Write src to dst.tmp.<pid>.<seq> in the same directory. Does not
 * touch dst. On error the temp is unlinked. tmp is filled for rename. */
static unsigned g_copy_seq;

static int
copy_to_tmp(const char *src, const char *dst, char *tmp, size_t tmplen)
{
    int in = -1, out = -1, n;
    struct stash_buf *b = NULL;
    off_t off = 0;

    if (src == NULL || dst == NULL || tmp == NULL)
        return -1;
    if (mkdir_parents(dst) != 0)
        return -1;
    n = snprintf(tmp, tmplen, "%s.tmp.%d.%u", dst, (int)getpid(), g_copy_seq++);
    if (n < 0 || (size_t)n >= tmplen)
        return -1;
    in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0)
        return -1;
    out = open(tmp, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (out < 0)
        goto fail;
    b = stash_buf_acquire();
    if (b == NULL)
        goto fail;
    for (;;) {
        ssize_t r = read(in, b->data, b->cap);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            goto fail;
        }
        if (r == 0)
            break;
        if (stash_pwrite_full(out, b->data, (size_t)r, off) != 0)
            goto fail;
        off += r;
    }
    stash_buf_release(b);
    b = NULL;
    if (fs_fsync(out, tmp) != 0)
        goto fail;
    close(in);
    close(out);
    return 0;
fail:
    if (b != NULL)
        stash_buf_release(b);
    if (in >= 0)
        close(in);
    if (out >= 0)
        close(out);
    if (tmp[0] != '\0')
        unlink(tmp);
    tmp[0] = '\0';
    return -1;
}

/* Copy object and .meta to the other disk. Both temps are written
 * before either destination is renamed, so a failure unlinks only the
 * temps and leaves the previous mirror files in place. */
static int
mirror_pair(const char *bucket, const char *key,
            const char *obj_path, const char *meta_path)
{
    char mirror[1024], mm[1100], otmp[1200], mtmp[1200];
    int other, n;

    if (g_ndisks != 2)
        return 0;
    other = 1 - disk_index(key);
    if (stash_object_path(mirror, sizeof mirror, disk_of(other), bucket, key) != 0)
        return -1;
    n = snprintf(mm, sizeof mm, "%s.meta", mirror);
    if (n < 0 || (size_t)n >= sizeof mm)
        return -1;
    otmp[0] = mtmp[0] = '\0';
    if (copy_to_tmp(obj_path, mirror, otmp, sizeof otmp) != 0)
        return -1;
    if (copy_to_tmp(meta_path, mm, mtmp, sizeof mtmp) != 0) {
        unlink(otmp);
        return -1;
    }
    if (fs_rename(otmp, mirror) != 0) {
        unlink(otmp);
        unlink(mtmp);
        return -1;
    }
    if (fs_rename(mtmp, mm) != 0) {
        unlink(mtmp);
        return -1;
    }
    /* Object and .meta share a directory: one dirsync covers both. */
    if (fs_dirsync(mirror) != 0)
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
        if (mkdir(tmp, 0755) == 0) {
            /* A new directory is itself an entry in its parent. */
            if (fs_dirsync(tmp) != 0)
                return -1;
        } else if (errno != EEXIST) {
            /* unveil hides parents such as /tmp. Keep walking. */
            if (errno != ENOENT && errno != EACCES && errno != EPERM)
                return -1;
        }
        *p = '/';
    }
    if (mkdir(tmp, 0755) == 0) {
        if (fs_dirsync(tmp) != 0)
            return -1;
    } else if (errno != EEXIST)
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
    if (buf == NULL || g_cfg.data_dir == NULL || !bucket_ok(bucket))
        return -1;
    return stash_bucket_path(buf, buflen, disk_of(0), bucket);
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
    free(g_disk[0]);
    free(g_disk[1]);
    g_disk[0] = g_disk[1] = NULL;
    g_ndisks = 0;
    g_data_dir_own = owned;
    g_cfg = *cfg;
    g_cfg.data_dir = g_data_dir_own;
    {
        const char *d = getenv("STASH_TEST_RENAME_DELAY_MS");
        g_test_rename_delay_ms = 0;
        if (d != NULL && d[0] >= '1' && d[0] <= '9')
            g_test_rename_delay_ms = (unsigned)strtoul(d, NULL, 10) % 10000;
    }
    if (stash_fs_trace_fd < 0) {
        const char *tr = getenv("STASH_FS_TRACE");
        if (tr != NULL && tr[0] == '/')
            stash_fs_trace_fd = open(tr,
                O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    }

    {
        char *colon = strchr(owned, ':');
        if (colon != NULL && colon != owned && colon[1] != '\0') {
            *colon = '\0';
            g_disk[0] = strdup(owned);
            g_disk[1] = strdup(colon + 1);
            *colon = ':';
            if (g_disk[0] == NULL || g_disk[1] == NULL)
                return STASH_ERR_NOMEM;
            g_ndisks = 2;
        } else {
            g_disk[0] = strdup(owned);
            if (g_disk[0] == NULL)
                return STASH_ERR_NOMEM;
            g_ndisks = 1;
        }
    }

    if (stash_io_init(cfg->buf_size, cfg->pool_count) != 0)
        return STASH_ERR_NOMEM;
    for (int i = 0; i < g_ndisks; i++) {
        if (mkdir(g_disk[i], 0755) < 0 && errno != EEXIST)
            return STASH_ERR_IO;
        if (ensure_layout(g_disk[i]) != 0)
            return STASH_ERR_IO;
    }
    if (stash_catalog_boot() != STASH_OK)
        return STASH_ERR_IO;
    stash_convert_start();
    return STASH_OK;
}

void stash_fini(void) {
    stash_io_fini();
    free(g_data_dir_own);
    free(g_disk[0]);
    free(g_disk[1]);
    g_data_dir_own = NULL;
    g_disk[0] = g_disk[1] = NULL;
    g_ndisks = 0;
    g_cfg.data_dir = NULL;
}

int
stash_ndisks(void)
{
    return g_ndisks;
}

const char *
stash_disk(int i)
{
    return disk_of(i);
}

int
stash_disk_index(const char *key)
{
    return disk_index(key);
}

int
stash_find_object(char *buf, size_t buflen, const char *bucket,
    const char *key)
{
    return find_obj_path(buf, buflen, bucket, key);
}

int
stash_mkdir_for(const char *file_path)
{
    return mkdir_parents(file_path);
}

int
stash_fsync_file(int fd, const char *path)
{
    return fs_fsync(fd, path);
}

int
stash_rename_file(const char *from, const char *to)
{
    return fs_rename(from, to);
}

int
stash_dirsync_file(const char *file_path)
{
    return fs_dirsync(file_path);
}

unsigned
stash_test_rename_delay(void)
{
    return g_test_rename_delay_ms;
}

int
stash_bucket_exists(const char *bucket)
{
    int nd = g_ndisks > 0 ? g_ndisks : 1;
    int i, exists = 0;

    if (!bucket_ok(bucket))
        return STASH_ERR_INVAL;
    for (i = 0; i < nd; i++) {
        char path[1024];
        struct stat st;
        if (stash_bucket_path(path, sizeof path, disk_of(i), bucket) != 0)
            return STASH_ERR_INVAL;
        if (lstat(path, &st) != 0) {
            if (errno == ENOENT)
                continue;
            return STASH_ERR_IO;
        }
        if (S_ISDIR(st.st_mode))
            exists = 1;
    }
    return exists ? STASH_OK : STASH_ERR_NOTFOUND;
}

int
stash_mkbucket(const char *bucket)
{
    int i;

    if (!bucket_ok(bucket))
        return STASH_ERR_INVAL;
    for (i = 0; i < (g_ndisks > 0 ? g_ndisks : 1); i++) {
        char path[1100], db[1100];
        struct stat st;

        if (place_rel[0] != '\0') {
            char parent[1100];
            char *slash;
            int k;

            k = snprintf(parent, sizeof parent, "%s/%s", disk_of(i), place_rel);
            if (k < 0 || (size_t)k >= sizeof parent)
                return STASH_ERR_IO;
            if (mkdir(parent, 0755) < 0 && errno != EEXIST) {
                char partial[1100];
                size_t L;

                if (snprintf(partial, sizeof partial, "%s/", disk_of(i)) >=
                    (int)sizeof partial)
                    return STASH_ERR_IO;
                slash = parent + strlen(disk_of(i)) + 1;
                while ((slash = strchr(slash, '/')) != NULL) {
                    *slash = '\0';
                    if (mkdir(parent, 0755) < 0 && errno != EEXIST) {
                        *slash = '/';
                        return STASH_ERR_IO;
                    }
                    *slash = '/';
                    slash++;
                }
                if (mkdir(parent, 0755) < 0 && errno != EEXIST)
                    return STASH_ERR_IO;
            }
            k = snprintf(parent, sizeof parent, "%s/%s-dbs", disk_of(i),
                place_rel);
            if (k < 0 || (size_t)k >= sizeof parent)
                return STASH_ERR_IO;
            if (mkdir(parent, 0755) < 0 && errno != EEXIST)
                return STASH_ERR_IO;
        } else if (ensure_layout(disk_of(i)) != 0)
            return STASH_ERR_IO;
        if (stash_bucket_path(path, sizeof path, disk_of(i), bucket) != 0)
            return STASH_ERR_INVAL;
        if (lstat(path, &st) == 0 && !S_ISDIR(st.st_mode))
            return STASH_ERR_INVAL;
        if (mkdir(path, 0755) < 0 && errno != EEXIST)
            return STASH_ERR_IO;
        if (stash_catalog_path(db, sizeof db, disk_of(i), bucket) != 0)
            return STASH_ERR_INVAL;
        if (stash_catalog_create(db) != 0)
            return STASH_ERR_IO;
    }
    return STASH_OK;
}

/*
 * DeleteBucket helpers. A bucket directory tree is "empty" when it holds
 * no regular files (objects, .meta, temps) and no multipart upload
 * directories. Empty subdirectories do not count: S3 counts objects and
 * in-progress multipart uploads only. in_multipart is set while walking
 * inside .multipart, where every upload-id directory is an upload in
 * progress even if it has no parts yet.
 */
static int
bucket_tree_has_content(const char *dirpath, int in_multipart)
{
    DIR *dir;
    struct dirent *ent;
    int found = 0;

    dir = opendir(dirpath);
    if (dir == NULL)
        return errno == ENOENT ? 0 : -1;
    while (!found && (ent = readdir(dir)) != NULL) {
        char path[1200];
        struct stat st;
        int n;

        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;
        n = snprintf(path, sizeof path, "%s/%s", dirpath, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof path) {
            found = -1;
            break;
        }
        if (lstat(path, &st) != 0) {
            if (errno == ENOENT)
                continue;
            found = -1;
            break;
        }
        if (!S_ISDIR(st.st_mode)) {
            found = 1;
        } else if (in_multipart) {
            found = 1;
        } else {
            found = bucket_tree_has_content(path,
                strcmp(ent->d_name, ".multipart") == 0);
        }
    }
    closedir(dir);
    return found;
}

/* Remove a directory tree that bucket_tree_has_content found empty.
 * Missing is fine. Anything left that is not a directory is an error. */
static int
remove_empty_tree(const char *dirpath)
{
    DIR *dir;
    struct dirent *ent;

    dir = opendir(dirpath);
    if (dir == NULL)
        return errno == ENOENT ? 0 : -1;
    while ((ent = readdir(dir)) != NULL) {
        char path[1200];
        struct stat st;
        int n;

        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;
        n = snprintf(path, sizeof path, "%s/%s", dirpath, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof path) {
            closedir(dir);
            return -1;
        }
        if (lstat(path, &st) != 0) {
            if (errno == ENOENT)
                continue;
            closedir(dir);
            return -1;
        }
        if (!S_ISDIR(st.st_mode) || remove_empty_tree(path) != 0) {
            closedir(dir);
            return -1;
        }
    }
    closedir(dir);
    if (rmdir(dirpath) != 0 && errno != ENOENT)
        return -1;
    return 0;
}

/*
 * DELETE /bucket. The bucket exists if its directory is on any disk.
 * STASH_ERR_NOTFOUND: on no disk. STASH_ERR_EXISTS: objects or multipart
 * uploads remain; nothing is removed. Disk 0 is removed first. A failure
 * to remove the copy on another disk is STASH_ERR_IO, as a failed mirror
 * write is for PUT.
 */
int
stash_rmbucket(const char *bucket)
{
    int nd = g_ndisks > 0 ? g_ndisks : 1;
    int i, exists = 0;

    if (!bucket_ok(bucket))
        return STASH_ERR_INVAL;
    for (i = 0; i < nd; i++) {
        char path[1100];
        struct stat st;
        int rc;

        if (stash_bucket_path(path, sizeof path, disk_of(i), bucket) != 0)
            return STASH_ERR_INVAL;
        if (lstat(path, &st) != 0) {
            if (errno == ENOENT)
                continue;
            return STASH_ERR_IO;
        }
        if (!S_ISDIR(st.st_mode))
            return STASH_ERR_INVAL;
        exists = 1;
        rc = bucket_tree_has_content(path, 0);
        if (rc < 0)
            return STASH_ERR_IO;
        if (rc > 0)
            return STASH_ERR_EXISTS;
    }
    if (!exists)
        return STASH_ERR_NOTFOUND;
    for (i = 0; i < nd; i++) {
        char path[1100];
        char db[1100];

        if (stash_bucket_path(path, sizeof path, disk_of(i), bucket) != 0)
            return STASH_ERR_INVAL;
        if (remove_empty_tree(path) != 0) {
            fprintf(stderr, "stash: rmbucket %s: cannot remove %s: %s\n",
                bucket, path, strerror(errno));
            return STASH_ERR_IO;
        }
        if (stash_catalog_path(db, sizeof db, disk_of(i), bucket) == 0)
            unlink(db);
    }
    return STASH_OK;
}

/* PUT object from file descriptor. Reads exactly meta->size bytes. */
int stash_put_fd(const char *bucket, const char *key, int fd,
                 struct stash_meta *meta, const char *payload_hash) {
    return stash_put_body(bucket, key, fd, meta, payload_hash, NULL, NULL, 0);
}

/* PUT with an optional streaming body (chunked / aws-chunked). body NULL
 * is the plain Content-Length path. On success crc_b64 (13 bytes, or
 * NULL) gets base64 of the big-endian finalized CRC64-NVME. Nothing is
 * renamed into place unless the body framing and checksum trailer pass. */
int stash_put_body(const char *bucket, const char *key, int fd,
                   struct stash_meta *meta, const char *payload_hash,
                   struct stash_body *body, char *crc_b64, size_t crc_b64_cap) {
    char obj_path[1024];
    char tmp_path[1100] = "";
    char meta_path[1100];
    char meta_tmp[1100];
    struct stash_buf *buf = NULL;
    struct stash_meta m;
    uint64_t crc = CRC64_NVME_INIT;
    uint64_t total = 0;
    uint64_t xxh_lo = 0, xxh_hi = 0;
    XXH3_state_t xstate;
    MD5_CTX md5;
    SHA256_CTX sha;
    unsigned char dig[MD5_DIGEST_LENGTH];
    unsigned char shadig[SHA256_DIGEST_LENGTH];
    int out_fd = -1;
    int meta_fd = -1;
    int rc = STASH_ERR_IO;
    int n;
    ssize_t got = 0;
    struct stash_body local_body;
    struct stash_digest *dg = NULL;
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
    SHA256_Init(&sha);
    if (body == NULL) {
        stash_body_init(&local_body, fd, 0);
        local_body.have_expect = 1;
        local_body.expect_len = meta->size;
        body = &local_body;
    }
    dg = stash_digest_new();
    if (dg == NULL) {
        rc = STASH_ERR_NOMEM;
        goto out;
    }
    /* Bulk body. Nagle on for the read; the small status line comes after. */
    stash_tcp_nodelay(fd, 0);
    while ((got = stash_body_read(body, buf->data, buf->cap)) > 0) {
        if (stash_pwrite_full(out_fd, buf->data, (size_t)got, (off_t)total) != 0) {
            rc = STASH_ERR_IO;
            goto out;
        }
        crc = crc64_nvme_update(crc, buf->data, (size_t)got);
        XXH3_128bits_update(&xstate, buf->data, (size_t)got);
        MD5_Update(&md5, buf->data, (size_t)got);
        SHA256_Update(&sha, buf->data, (size_t)got);
        stash_digest_update(dg, buf->data, (size_t)got);
        total += (uint64_t)got;
    }
    stash_buf_release(buf);
    buf = NULL;
    stash_tcp_nodelay(fd, 1);
    if (got < 0) {
        rc = body->err != STASH_OK ? body->err : STASH_ERR_IO;
        goto out;
    }
    rc = stash_body_finish(body);
    if (rc != STASH_OK) {
        if (!body->chunked)
            rc = STASH_ERR_IO;	/* short plain body: old behaviour */
        goto out;
    }

    if (fs_fsync(out_fd, tmp_path) != 0)
        goto out;
    close(out_fd);
    out_fd = -1;

    m = *meta;
    if (m.mtime == 0)
        m.mtime = (uint64_t)time(NULL);
    m.size = total;
    MD5_Final(dig, &md5);
    SHA256_Final(shadig, &sha);
    if (payload_hash != NULL && payload_hash[0] != '\0' &&
        strcmp(payload_hash, "UNSIGNED-PAYLOAD") != 0 &&
        strcmp(payload_hash, "STREAMING-UNSIGNED-PAYLOAD-TRAILER") != 0) {
        if (stash_sigv4_payload_digest_match(payload_hash, shadig,
            sizeof shadig) != STASH_OK) {
            rc = STASH_ERR_SIGV4;
            goto out;
        }
    }
    m.crc64 = crc ^ CRC64_NVME_XOR;
    stash_digest_final(dg);
    rc = stash_trailer_verify(body, body->trailer_decl, m.crc64, dg,
        body->ck_detail, sizeof body->ck_detail);
    if (rc != STASH_OK)
        goto out;
    memcpy(m.etag, dig, MD5_DIGEST_LENGTH);
    m.etag_len = MD5_DIGEST_LENGTH;
    XXH3_128bits_digest(&xstate, &xxh_lo, &xxh_hi);
    m.xxh3_lo = xxh_lo;
    m.xxh3_hi = xxh_hi;

    meta_fd = open(meta_tmp, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (meta_fd < 0)
        goto out;
    if (stash_meta_write(meta_fd, key, &m) != 0)
        goto out;
    if (fs_fsync(meta_fd, meta_tmp) != 0)
        goto out;
    close(meta_fd);
    meta_fd = -1;

    if (fs_rename(tmp_path, obj_path) != 0)
        goto out;
    tmp_path[0] = '\0';
    if (g_test_rename_delay_ms > 0)
        usleep(g_test_rename_delay_ms * 1000);
    if (fs_rename(meta_tmp, meta_path) != 0) {
        unlink(obj_path);
        goto out;
    }
    meta_tmp[0] = '\0';
    if (fs_dirsync(obj_path) != 0) {
        stash_digest_free(dg);
        return STASH_ERR_IO;
    }
    if (mirror_pair(bucket, key, obj_path, meta_path) != 0) {
        stash_digest_free(dg);
        return STASH_ERR_IO;
    }
    *meta = m;
    if (crc_b64 != NULL && crc_b64_cap >= 13)
        stash_crc64_b64(m.crc64, crc_b64);
    stash_digest_free(dg);
    return STASH_OK;

out:
    stash_tcp_nodelay(fd, 1);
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
    stash_digest_free(dg);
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
    if (find_obj_path(obj_path, sizeof(obj_path), bucket, key) != 0)
        return STASH_ERR_NOTFOUND;

    in_fd = open(obj_path, O_RDONLY | O_CLOEXEC);
    if (in_fd < 0) return STASH_ERR_NOTFOUND;
    {
        unsigned char mag[2];
        ssize_t nr = read(in_fd, mag, 2);
        if (nr == 2 && mag[0] == 'M' && (mag[1] == '2' || mag[1] == '3')) {
            uint64_t id;
            char hx[41], hh[41];
            if (objv2_verify(in_fd, &id, hx, hh) != 0) {
                close(in_fd);
                return STASH_ERR_CRC;
            }
            offset += OBJV2_HDR;
        }
        lseek(in_fd, 0, SEEK_SET);
    }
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
    if (find_obj_path(obj_path, sizeof(obj_path), bucket, key) != 0)
        return STASH_ERR_NOTFOUND;
    fd = open(obj_path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        unsigned char mag[2];
        ssize_t nr = read(fd, mag, 2);
        if (nr == 2 && mag[0] == 'M' && (mag[1] == '2' || mag[1] == '3')) {
            uint64_t id;
            char hx[41], hh[41];
            stash_catalog *cat = NULL;
            struct stash_catrec rec;
            int di, ok = 0;

            memset(&rec, 0, sizeof rec);

            if (objv2_verify(fd, &id, hx, hh) != 0) {
                close(fd);
                return STASH_ERR_CRC;
            }
            close(fd);
            fd = -1;
            for (di = 0; di < g_ndisks; di++) {
                char db[1100];
                size_t dl = strlen(disk_of(di));
                if (strncmp(obj_path, disk_of(di), dl) != 0 ||
                    obj_path[dl] != '/')
                    continue;
                if (stash_catalog_path(db, sizeof db, disk_of(di), bucket) != 0)
                    return STASH_ERR_IO;
                if (stash_catalog_open(db, &cat) != 0)
                    return STASH_ERR_IO;
                if (stash_catalog_get(cat, key, &rec) == 0 &&
                    rec.rowid == id)
                    ok = 1;
                stash_catalog_close(cat);
                break;
            }
            if (!ok)
                return STASH_ERR_CRC;
            memset(meta, 0, sizeof *meta);
            meta->size = rec.size;
            meta->mtime = rec.mtime;
            meta->crc64 = rec.crc64;
            meta->xxh3_lo = rec.xxh_lo;
            meta->xxh3_hi = rec.xxh_hi;
            meta->etag_len = rec.etag_len;
            if (rec.etag_len > 0 && rec.etag_len <= 18)
                memcpy(meta->etag, rec.etag, (size_t)rec.etag_len);
            return STASH_OK;
        }
        close(fd);
        fd = -1;
    }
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

/* DELETE object. The file and the catalog row go together, on every
 * disk, and a leftover .meta from an unconverted object goes too. */
int stash_delete(const char *bucket, const char *key) {
    char obj_path[1024];
    int i, nd;

    if (find_obj_path(obj_path, sizeof(obj_path), bucket, key) != 0)
        return STASH_ERR_NOTFOUND;
    nd = g_ndisks > 0 ? g_ndisks : 1;
    for (i = 0; i < nd; i++) {
        char obj[1024], meta_path[1100];
        int n;

        if (stash_object_path(obj, sizeof obj, disk_of(i), bucket, key) != 0)
            continue;
        n = snprintf(meta_path, sizeof meta_path, "%s.meta", obj);
        if (n > 0 && (size_t)n < sizeof meta_path)
            unlink(meta_path);
    }
    return stash_object_remove(bucket, key);
}

/* Copy src onto dst. Bytes stay in this process. The stored etag is
 * kept as-is, including a multipart "-N" etag, because that etag is not
 * the MD5 of the concatenated object. The payload is published, so a
 * v2 header is not treated as object bytes. */
int
stash_copy_object(const char *dst_bucket, const char *dst_key,
    const char *src_bucket, const char *src_key, struct stash_meta *out)
{
    return stash_copy_replace(dst_bucket, dst_key, src_bucket, src_key, out,
        0, NULL, NULL, NULL, NULL, NULL, 0);
}

int
stash_copy_replace(const char *dst_bucket, const char *dst_key,
    const char *src_bucket, const char *src_key, struct stash_meta *out,
    int replace, const char *ctype, const char *disp, const char *cache,
    const char *enc, const void *extra, size_t extra_len)
{
    char src[1024];
    struct stash_meta m;
    struct stash_catrec rec;
    stash_catalog *cat = NULL;
    int fd = -1, brc, same, i;
    off_t off = 0;
    uint64_t len;
    struct stat st;
    const char *use_ct, *use_disp, *use_cache, *use_enc;
    const void *use_extra;
    size_t use_elen;

    if (out == NULL)
        return STASH_ERR_INVAL;
    if (!bucket_ok(dst_bucket) || !key_writable(dst_key) ||
        !bucket_ok(src_bucket) || !key_ok(src_key))
        return STASH_ERR_INVAL;
    same = strcmp(dst_bucket, src_bucket) == 0 &&
        strcmp(dst_key, src_key) == 0;
    if (same && !replace)
        return STASH_ERR_INVAL;
    brc = stash_bucket_exists(dst_bucket);
    if (brc != STASH_OK)
        return brc;
    memset(&m, 0, sizeof m);
    memset(&rec, 0, sizeof rec);
    if (stash_head(src_bucket, src_key, &m) != STASH_OK)
        return STASH_ERR_NOTFOUND;
    if (find_obj_path(src, sizeof src, src_bucket, src_key) != 0)
        return STASH_ERR_NOTFOUND;
    fd = open(src, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return STASH_ERR_NOTFOUND;
    if (fstat(fd, &st) != 0 || st.st_size < 0) {
        close(fd);
        return STASH_ERR_IO;
    }
    len = (uint64_t)st.st_size;
    {
        unsigned char mag[2];
        ssize_t nr = pread(fd, mag, 2, 0);
        if (nr == 2 && mag[0] == 'M' && (mag[1] == '2' || mag[1] == '3')) {
            uint64_t id;
            char hx[41], hh[41];
            if (objv2_verify(fd, &id, hx, hh) != 0 ||
                st.st_size < OBJV2_HDR) {
                close(fd);
                return STASH_ERR_CRC;
            }
            off = OBJV2_HDR;
            len = (uint64_t)st.st_size - OBJV2_HDR;
        }
    }
    use_ct = replace ? ctype : NULL;
    use_disp = replace ? disp : NULL;
    use_cache = replace ? cache : NULL;
    use_enc = replace ? enc : NULL;
    use_extra = replace ? extra : NULL;
    use_elen = replace ? extra_len : 0;
    if (!replace) {
        for (i = 0; i < (g_ndisks > 0 ? g_ndisks : 1); i++) {
            char db[1100];
            size_t dl = strlen(disk_of(i));
            if (strncmp(src, disk_of(i), dl) != 0 || src[dl] != '/')
                continue;
            if (stash_catalog_path(db, sizeof db, disk_of(i),
                src_bucket) != 0)
                break;
            if (stash_catalog_open(db, &cat) == 0) {
                if (stash_catalog_get(cat, src_key, &rec) == 0) {
                    use_ct = rec.content_type;
                    use_disp = rec.content_disp;
                    use_cache = rec.cache_control;
                    use_enc = rec.content_enc;
                    use_extra = rec.extra;
                    use_elen = rec.extra_len;
                }
                stash_catalog_close(cat);
            }
            break;
        }
    }
    m.size = len;
    m.mtime = (uint64_t)time(NULL);
    brc = stash_publish(dst_bucket, dst_key, fd, off, len, &m,
        use_ct, use_disp, use_cache, use_enc, use_extra, use_elen);
    close(fd);
    if (brc != STASH_OK)
        return brc;
    *out = m;
    return STASH_OK;
}

/* Multipart operations */
int stash_multipart_init(const char *bucket, const char *key, char **upload_id) {
    static unsigned mpu_seq;
    char mp_dir[1024];
    int n;

    *upload_id = NULL;
    if (!bucket_ok(bucket) || !key_writable(key))
        return STASH_ERR_INVAL;
    /* Generate upload ID */
    *upload_id = malloc(64);
    if (*upload_id == NULL)
        return STASH_ERR_NOMEM;
    /* pid+time alone repeats for two uploads started in the same second
     * (rclone runs several at once); they then shared one directory. */
    /* Create multipart directory */
    {
        char base[1024];
        if (stash_bucket_path(base, sizeof base, disk_of(0), bucket) != 0)
            goto bad;
        n = snprintf(mp_dir, sizeof(mp_dir), "%s/.multipart", base);
    }
    if (n < 0 || (size_t)n >= sizeof(mp_dir))
        goto bad;
    mkdir(mp_dir, 0755);
    /* Several storage workers create uploads at once, and a restarted
     * worker can get an old pid back: the directory must be new. */
    for (int tries = 0; ; tries++) {
        snprintf(*upload_id, 64, "upload-%d-%lld-%u", getpid(),
            (long long)time(NULL), mpu_seq++);
        {
            char base[1024];
            if (stash_bucket_path(base, sizeof base, disk_of(0), bucket) != 0)
                goto bad;
            n = snprintf(mp_dir, sizeof(mp_dir), "%s/.multipart/%s",
                base, *upload_id);
        }
        if (n < 0 || (size_t)n >= sizeof(mp_dir))
            goto bad;
        if (mkdir(mp_dir, 0755) == 0)
            break;
        if (errno != EEXIST || tries >= 64)
            goto bad;
    }
    
    return STASH_OK;
bad:
    free(*upload_id);
    *upload_id = NULL;
    return STASH_ERR_IO;
}

int stash_multipart_put_part(const char *bucket, const char *key,
                             const char *upload_id, int part_number, int fd,
                             const struct stash_meta *meta,
                             const char *payload_hash, char *etag_hex) {
    return stash_multipart_put_part_body(bucket, key, upload_id, part_number,
        fd, meta, payload_hash, etag_hex, NULL, NULL, 0);
}

int stash_multipart_put_part_body(const char *bucket, const char *key,
                             const char *upload_id, int part_number, int fd,
                             const struct stash_meta *meta,
                             const char *payload_hash, char *etag_hex,
                             struct stash_body *body, char *crc_b64,
                             size_t crc_b64_cap) {
    char part_path[1024];
    char tmp_path[1100] = "";
    struct stash_body local_body;
    struct stash_digest *dg = NULL;
    uint64_t crc = CRC64_NVME_INIT;
    SHA256_CTX sha;
    MD5_CTX pmd5;
    unsigned char shadig[SHA256_DIGEST_LENGTH];
    unsigned char pdig[MD5_DIGEST_LENGTH];

    if (etag_hex != NULL)
        etag_hex[0] = '\0';

    if (!bucket_ok(bucket) || !key_writable(key) || !upload_id_ok(upload_id) ||
        part_number < 1 || part_number > 10000)
        return STASH_ERR_INVAL;
    if (stash_multipart_path(part_path, sizeof(part_path), disk_of(0), bucket,
        key, upload_id, part_number) != 0)
        return STASH_ERR_INVAL;

    /* O_TRUNC, not O_EXCL: a client retries a failed part with the same
     * number and the retry has to replace it. */
    /* Write a temp file and rename over the part only on success: a
     * failed retry (short body, bad checksum trailer) leaves the part
     * stored by an earlier good upload untouched. */
    if (snprintf(tmp_path, sizeof tmp_path, "%s.tmp.%d", part_path,
        (int)getpid()) >= (int)sizeof tmp_path)
        return STASH_ERR_INVAL;
    int out_fd = open(tmp_path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (out_fd < 0) return STASH_ERR_IO;
    
    struct stash_buf *buf = stash_buf_acquire();
    off_t part_bytes = 0;
    if (!buf) {
        close(out_fd);
        unlink(tmp_path);
        return STASH_ERR_NOMEM;
    }
    
    {
        /* Exactly Content-Length bytes (plain), or the decoded chunked
         * body. Zero means an empty part, not "read until EOF". */
        uint64_t got = 0;
        off_t off = 0;
        ssize_t n;
        int rc;

        if (body == NULL) {
            stash_body_init(&local_body, fd, 0);
            local_body.have_expect = 1;
            local_body.expect_len = meta ? meta->size : 0;
            body = &local_body;
        }
        dg = stash_digest_new();
        if (dg == NULL) {
            stash_buf_release(buf);
            close(out_fd);
            unlink(tmp_path);
            return STASH_ERR_NOMEM;
        }
        SHA256_Init(&sha);
        MD5_Init(&pmd5);
        stash_tcp_nodelay(fd, 0);
        while ((n = stash_body_read(body, buf->data, buf->cap)) > 0) {
            if (stash_pwrite_full(out_fd, buf->data, (size_t)n, off) != 0) {
                stash_tcp_nodelay(fd, 1);
                stash_buf_release(buf);
                close(out_fd);
                unlink(tmp_path);
                stash_digest_free(dg);
                return STASH_ERR_IO;
            }
            SHA256_Update(&sha, buf->data, (size_t)n);
            MD5_Update(&pmd5, buf->data, (size_t)n);
            crc = crc64_nvme_update(crc, buf->data, (size_t)n);
            stash_digest_update(dg, buf->data, (size_t)n);
            off += n;
            got += (uint64_t)n;
        }
        stash_tcp_nodelay(fd, 1);
        rc = n < 0 ? (body->err != STASH_OK ? body->err : STASH_ERR_IO)
            : stash_body_finish(body);
        if (rc != STASH_OK) {
            if (!body->chunked)
                rc = STASH_ERR_IO;
            /* Short or failed body: do not leave a truncated part
             * that complete would splice into the object. */
            stash_buf_release(buf);
            close(out_fd);
            unlink(tmp_path);
            stash_digest_free(dg);
            return rc;
        }
        SHA256_Final(shadig, &sha);
        MD5_Final(pdig, &pmd5);
        part_bytes = off;
    }
    
    stash_buf_release(buf);
    if (fs_fsync(out_fd, tmp_path) != 0) {
        close(out_fd);
        unlink(tmp_path);
        stash_digest_free(dg);
        return STASH_ERR_IO;
    }
    /* The part is on disk. Drop its pages so a 1 GiB upload of 5 MiB
     * parts does not leave the whole object cached. */
    stash_forget_read(out_fd, 0, part_bytes);
    close(out_fd);
    /* Same rule as put_fd: a real digest must match the bytes read. */
    if (payload_hash != NULL && payload_hash[0] != '\0' &&
        strcmp(payload_hash, "UNSIGNED-PAYLOAD") != 0 &&
        strcmp(payload_hash, "STREAMING-UNSIGNED-PAYLOAD-TRAILER") != 0 &&
        stash_sigv4_payload_digest_match(payload_hash, shadig,
        sizeof shadig) != STASH_OK) {
        unlink(tmp_path);
        stash_digest_free(dg);
        return STASH_ERR_SIGV4;
    }
    stash_digest_final(dg);
    {
        int trc = stash_trailer_verify(body, body->trailer_decl,
            crc ^ CRC64_NVME_XOR, dg, body->ck_detail,
            sizeof body->ck_detail);

        if (trc != STASH_OK) {
            unlink(tmp_path);
            stash_digest_free(dg);
            return trc;
        }
    }
    stash_digest_free(dg);
    if (fs_rename(tmp_path, part_path) != 0) {
        unlink(tmp_path);
        return STASH_ERR_IO;
    }
    if (fs_dirsync(part_path) != 0)
        return STASH_ERR_IO;
    if (crc_b64 != NULL && crc_b64_cap >= 13)
        stash_crc64_b64(crc ^ CRC64_NVME_XOR, crc_b64);
    /* S3 part ETag: hex MD5 of the part bytes. */
    if (etag_hex != NULL)
        md5_hex(pdig, etag_hex);
    return STASH_OK;
}

static void
mpu_heartbeat(int fd, time_t *last)
{
    int iv = 10;
    const char *e = getenv("STASH_TEST_HEARTBEAT_S");

    if (fd < 0 || last == NULL)
        return;
    if (e != NULL && e[0] != '\0') {
        iv = atoi(e);
        if (iv < 1)
            iv = 1;
    }
    if (time(NULL) - *last < iv)
        return;
    (void)stash_write_full(fd, " ", 1);
    *last = time(NULL);
}

int stash_multipart_complete(const char *bucket, const char *key,
                             const char *upload_id, int part_count,
                             const int *part_numbers,
                             const char **part_etags, int beat_fd) {
    time_t beat = time(NULL);
    (void)part_etags;
    /* Concatenate parts */
    char obj_path[1024];

    if (!upload_id_ok(upload_id) || part_count < 1 ||
        make_obj_path(obj_path, sizeof(obj_path), bucket, key) != 0)
        return STASH_ERR_INVAL;
    
    char tmp_path[1100];
    {
        unsigned char rnd[8];
        char hex[17];
        const char *base = strrchr(obj_path, '/');
        int i;

        if (base == NULL)
            return STASH_ERR_INVAL;
        arc4random_buf(rnd, sizeof rnd);
        for (i = 0; i < 8; i++)
            snprintf(hex + i * 2, 3, "%02x", rnd[i]);
        if (snprintf(tmp_path, sizeof tmp_path, "%.*s/.%s.%s",
            (int)(base - obj_path), obj_path, hex, base + 1)
            >= (int)sizeof tmp_path)
            return STASH_ERR_INVAL;
    }
    
    if (mkdir_parents(obj_path) != 0)
        return STASH_ERR_IO;
    int out_fd = open(tmp_path, O_RDWR | O_CREAT | O_EXCL, 0644);
    if (out_fd < 0) return STASH_ERR_IO;
    
    struct stash_buf *buf = stash_buf_acquire();
    if (!buf) {
        close(out_fd);
        return STASH_ERR_NOMEM;
    }
    
    /* S3 multipart ETag: MD5 of the concatenated binary part MD5s, plus
     * "-<part count>". md5 below is over the part digests, not the data. */
    MD5_CTX md5;
    unsigned char dig[MD5_DIGEST_LENGTH];
    struct stash_leafhash leaf;
    char root[41];
    MD5_Init(&md5);
    stash_leafhash_init(&leaf, 0);
    off_t offset = 0;
    off_t dirty = 0;
    for (int i = 0; i < part_count; i++) {
        char part_path[1024];
        if (part_numbers[i] < 1 || part_numbers[i] > 10000 ||
            stash_multipart_path(part_path, sizeof(part_path), disk_of(0),
            bucket, key, upload_id, part_numbers[i]) != 0) {
            stash_buf_release(buf);
            close(out_fd);
            unlink(tmp_path);
            return STASH_ERR_INVAL;
        }
        
        int in_fd = open(part_path, O_RDONLY);
        if (in_fd < 0) {
            stash_buf_release(buf);
            close(out_fd);
            unlink(tmp_path);
            return STASH_ERR_NOTFOUND;
        }
        
        MD5_CTX pmd5;
        unsigned char pdig[MD5_DIGEST_LENGTH];
        off_t part_at = 0;
        MD5_Init(&pmd5);
        while (1) {
            ssize_t n = read(in_fd, buf->data, buf->cap);
            if (n < 0 && errno == EINTR) continue;
            if (n == 0) break;
            /* A read error used to end the part quietly and splice a
             * short object together. */
            if (n < 0 || stash_pwrite_full(out_fd, buf->data, n,
                (off_t)OBJV2_HDR + offset) != 0) {
                stash_buf_release(buf);
                close(in_fd);
                close(out_fd);
                unlink(tmp_path);
                return STASH_ERR_IO;
            }
            if (stash_leafhash_update(&leaf, buf->data, (size_t)n) != 0) {
                stash_buf_release(buf);
                close(in_fd);
                close(out_fd);
                unlink(tmp_path);
                return STASH_ERR_IO;
            }
            MD5_Update(&pmd5, buf->data, (size_t)n);
            offset += n;
            part_at += n;
            stash_pace_dirty(out_fd, &dirty, offset);
            mpu_heartbeat(beat_fd, &beat);
        }
        stash_forget_read(in_fd, 0, part_at);
        close(in_fd);
        unlink(part_path);
        MD5_Final(pdig, &pmd5);
        MD5_Update(&md5, pdig, sizeof pdig);
    }
    
    stash_buf_release(buf);
    
    {
        struct stash_meta m;
        int prc;
        memset(&m, 0, sizeof m);
        m.size = (uint64_t)offset;
        m.mtime = (uint64_t)time(NULL);
        MD5_Final(dig, &md5);
        /* Stored as the 16 digest bytes plus the part count (uint16 LE);
         * etag_len 18 marks a multipart ETag ("<hex>-<count>"). A plain
         * object has etag_len 16. */
        memcpy(m.etag, dig, MD5_DIGEST_LENGTH);
        m.etag[MD5_DIGEST_LENGTH] = (uint8_t)(part_count & 0xff);
        m.etag[MD5_DIGEST_LENGTH + 1] = (uint8_t)((part_count >> 8) & 0xff);
        m.etag_len = MD5_DIGEST_LENGTH + 2;
        if (stash_leafhash_final(&leaf, root, NULL) != 0) {
            close(out_fd);
            unlink(tmp_path);
            return STASH_ERR_IO;
        }
        prc = stash_publish_inplace(bucket, key, out_fd, tmp_path,
            (uint64_t)offset, &m, NULL, NULL, NULL, NULL, NULL, 0,
            root);
        close(out_fd);
        return prc;
    }
}

int stash_multipart_abort(const char *bucket, const char *key,
                          const char *upload_id) {
    char mp_dir[1024];
    DIR *dir;
    struct dirent *ent;
    int n;

    (void)key;
    if (!bucket_ok(bucket) || !upload_id_ok(upload_id))
        return STASH_ERR_INVAL;
    {
        char base[1024];
        if (stash_bucket_path(base, sizeof base, disk_of(0), bucket) != 0)
            return STASH_ERR_INVAL;
        n = snprintf(mp_dir, sizeof(mp_dir), "%s/.multipart/%s",
            base, upload_id);
    }
    if (n < 0 || (size_t)n >= sizeof(mp_dir))
        return STASH_ERR_INVAL;
    dir = opendir(mp_dir);
    if (dir) {
        while ((ent = readdir(dir)) != NULL) {
            char path[1200];
            if (ent->d_name[0] == '.')
                continue;
            snprintf(path, sizeof path, "%s/%s", mp_dir, ent->d_name);
            unlink(path);
        }
        closedir(dir);
    }
    rmdir(mp_dir);
    return STASH_OK;
}

static int
mpu_write_result(int fd, const char *bucket, const char *key, const char *etag)
{
    char be[512], ke[1024], body[2048];
    const char *b, *k;
    size_t o;
    int n;

    o = 0;
    for (b = bucket ? bucket : ""; *b && o + 6 < sizeof be; b++) {
        if (*b == '<') { memcpy(be + o, "&lt;", 4); o += 4; }
        else if (*b == '>') { memcpy(be + o, "&gt;", 4); o += 4; }
        else if (*b == '&') { memcpy(be + o, "&amp;", 5); o += 5; }
        else be[o++] = *b;
    }
    be[o] = '\0';
    o = 0;
    for (k = key ? key : ""; *k && o + 6 < sizeof ke; k++) {
        if (*k == '<') { memcpy(ke + o, "&lt;", 4); o += 4; }
        else if (*k == '>') { memcpy(ke + o, "&gt;", 4); o += 4; }
        else if (*k == '&') { memcpy(ke + o, "&amp;", 5); o += 5; }
        else ke[o++] = *k;
    }
    ke[o] = '\0';
    n = snprintf(body, sizeof body,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<CompleteMultipartUploadResult>"
        "<Bucket>%s</Bucket><Key>%s</Key>"
        "<ETag>&quot;%s&quot;</ETag>"
        "</CompleteMultipartUploadResult>\n",
        be, ke, etag ? etag : "");
    if (n < 0 || (size_t)n >= sizeof body)
        return -1;
    return stash_write_full(fd, body, (size_t)n);
}

int stash_multipart_complete_fd(const char *bucket, const char *key,
                                const char *upload_id, int fd, size_t xml_len,
                                const char *payload_hash)
{
    unsigned char shadig[SHA256_DIGEST_LENGTH];
    char *xml;
    int parts[10000];
    int nparts = 0;
    size_t got = 0;
    char *p;
    int rc;

    if (xml_len > 1024 * 1024)
        return STASH_ERR_INVAL;
    xml = malloc(xml_len + 1);
    if (xml == NULL)
        return STASH_ERR_NOMEM;
    while (got < xml_len) {
        ssize_t n = read(fd, xml + got, xml_len - got);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            stash_conn_broken_set();
            free(xml);
            return STASH_ERR_IO;
        }
        if (n == 0)
            break;
        got += (size_t)n;
    }
    xml[got] = '\0';
    if (got != xml_len) {
        free(xml);
        return STASH_ERR_IO;
    }
    if (payload_hash != NULL && payload_hash[0] != '\0' &&
        strcmp(payload_hash, "UNSIGNED-PAYLOAD") != 0) {
        SHA256((const unsigned char *)xml, got, shadig);
        if (stash_sigv4_payload_digest_match(payload_hash, shadig,
            sizeof shadig) != STASH_OK) {
            free(xml);
            return STASH_ERR_SIGV4;
        }
    }
    p = xml;
    while ((p = strstr(p, "<PartNumber>")) != NULL && nparts < 10000) {
        parts[nparts++] = atoi(p + 12);
        p += 12;
    }
    free(xml);
    if (nparts < 1)
        return STASH_ERR_INVAL;

    {
        char done[1100];
        int n;
        struct stat st;
        {
            char base[1024];
            n = -1;
            if (stash_bucket_path(base, sizeof base, disk_of(0), bucket) == 0)
                n = snprintf(done, sizeof done, "%s/.multipart/done-%s",
                    base, upload_id);
        }
        if (n > 0 && (size_t)n < sizeof done &&
            lstat(done, &st) == 0 && S_ISREG(st.st_mode)) {
            char etag[128];
            FILE *fp;
            const char *e = getenv("STASH_COMPLETE_DONE_S");
            int keep = e && e[0] ? atoi(e) : 86400;
            if (keep > 0 && (time(NULL) - st.st_mtime) > keep)
                unlink(done);
            else if ((fp = fopen(done, "r")) != NULL) {
                if (fgets(etag, sizeof etag, fp) != NULL) {
                    size_t el = strlen(etag);
                    while (el > 0 && (etag[el - 1] == '\n' ||
                        etag[el - 1] == '\r'))
                        etag[--el] = '\0';
                    fclose(fp);
                    if (stash_http_open(fd, 200, "OK",
                        "Content-Type: application/xml\r\n") != 0)
                        return STASH_ERR_IO;
                    return mpu_write_result(fd, bucket, key, etag);
                }
                fclose(fp);
            }
        }
    }

    /* The object is on disk before any status byte is written. A 200
     * sent first made clients look up a key that did not exist yet,
     * and a failed complete still looked like success. */
    rc = stash_multipart_complete(bucket, key, upload_id, nparts, parts,
        NULL, -1);
    if (rc != STASH_OK) {
        const char *err =
            "<Error><Code>InternalError</Code>"
            "<Message>complete failed</Message></Error>\n";
        if (stash_http_open(fd, 500, "Internal Server Error",
            "Content-Type: application/xml\r\n") != 0)
            return STASH_ERR_IO;
        (void)stash_write_full(fd, err, strlen(err));
        return STASH_OK;
    }
    if (stash_http_open(fd, 200, "OK",
        "Content-Type: application/xml\r\n") != 0)
        return STASH_ERR_IO;
    {
        char etag[128];
        char done[1100];
        FILE *fp;
        int n;
        struct stash_meta m;

        etag[0] = '\0';
        if (stash_head(bucket, key, &m) == STASH_OK && m.etag_len >= 16) {
            static const char hex[] = "0123456789abcdef";
            int i, o = 0;
            for (i = 0; i < 16 && o + 2 < (int)sizeof etag; i++) {
                etag[o++] = hex[(m.etag[i] >> 4) & 0xf];
                etag[o++] = hex[m.etag[i] & 0xf];
            }
            if (m.etag_len >= 18) {
                unsigned cnt = m.etag[16] | ((unsigned)m.etag[17] << 8);
                snprintf(etag + o, sizeof etag - (size_t)o, "-%u", cnt);
            } else
                etag[o] = '\0';
        }
        if (etag[0] == '\0')
            snprintf(etag, sizeof etag, "complete");
        if (mpu_write_result(fd, bucket, key, etag) != 0)
            return STASH_ERR_IO;
        {
            char base[1024];
            n = -1;
            if (stash_bucket_path(base, sizeof base, disk_of(0), bucket) == 0)
                n = snprintf(done, sizeof done, "%s/.multipart/done-%s",
                    base, upload_id);
        }
        if (n > 0 && (size_t)n < sizeof done &&
            (fp = fopen(done, "w")) != NULL) {
            fprintf(fp, "%s\n", etag);
            fclose(fp);
        }
        stash_multipart_abort(bucket, key, upload_id);
    }
    return STASH_OK;
}

/* Circuit PUT temp: <object>.tmp.cir.<decimal tag>. Any shuttle can
 * pwrite it; the tag is the transfer id, not a pid. */
static int
cir_tag_ok(const char *tag)
{
    const unsigned char *p;

    if (tag == NULL || tag[0] == '\0' || strlen(tag) > 16)
        return 0;
    for (p = (const unsigned char *)tag; *p; p++) {
        if (*p < '0' || *p > '9')
            return 0;
    }
    return 1;
}

static int
cir_tmp_path(char *buf, size_t buflen, const char *bucket, const char *key,
    const char *tag)
{
    char obj[1024];
    int n;

    if (!cir_tag_ok(tag))
        return -1;
    if (make_obj_path(obj, sizeof obj, bucket, key) != 0)
        return -1;
    n = snprintf(buf, buflen, "%s.tmp.cir.%s", obj, tag);
    if (n < 0 || (size_t)n >= buflen)
        return -1;
    return 0;
}

static int
lh_side(char *dst, size_t n, const char *tmp)
{
    int k = snprintf(dst, n, "%s.lh", tmp);

    return (k < 0 || (size_t)k >= n) ? -1 : 0;
}

/* Cargo is one CIR_CHUNK (1 MiB) and the next cargo is not sent until
 * this one is stored, so the bytes of one PUT arrive in order. The
 * leaf state is a few SHA contexts, kept beside the temp because the
 * next cargo may be written by a different shuttle. */
static void
lh_note(const char *tmp, const void *buf, size_t n, uint64_t offset)
{
    char path[1400];
    int fd;
    struct stash_leafhash st;

    if (lh_side(path, sizeof path, tmp) != 0)
        return;
    fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0)
        return;
    while (flock(fd, LOCK_EX) != 0) {
        if (errno != EINTR) {
            close(fd);
            return;
        }
    }
    if (stash_leafhash_load(&st, fd) != 0)
        stash_leafhash_init(&st, 0);
    if (st.bad || st.total != offset)
        st.bad = 1;
    else if (stash_leafhash_update(&st, buf, n) != 0)
        st.bad = 1;
    (void)stash_leafhash_save(&st, fd);
    (void)flock(fd, LOCK_UN);
    close(fd);
}

static int
lh_root(const char *tmp, uint64_t payload_len, char hex[41])
{
    char path[1400];
    int fd, rc;
    struct stash_leafhash st;

    if (lh_side(path, sizeof path, tmp) != 0)
        return -1;
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    while (flock(fd, LOCK_SH) != 0) {
        if (errno != EINTR) {
            close(fd);
            return -1;
        }
    }
    rc = stash_leafhash_load(&st, fd);
    (void)flock(fd, LOCK_UN);
    close(fd);
    if (rc != 0 || st.bad || st.total != payload_len)
        return -1;
    return stash_leafhash_final(&st, hex, NULL);
}

static void
lh_drop(const char *tmp)
{
    char path[1400];

    if (lh_side(path, sizeof path, tmp) == 0)
        unlink(path);
}

int
stash_circuit_pwrite(const char *bucket, const char *key, const char *tag,
    const void *buf, size_t n, uint64_t offset)
{
    char tmp[1200];
    char obj[1024];
    int fd, rc = -1;

    if (buf == NULL && n > 0)
        return STASH_ERR_INVAL;
    if (make_obj_path(obj, sizeof obj, bucket, key) != 0)
        return STASH_ERR_INVAL;
    if (mkdir_parents(obj) != 0)
        return STASH_ERR_IO;
    if (cir_tmp_path(tmp, sizeof tmp, bucket, key, tag) != 0)
        return STASH_ERR_INVAL;
    fd = open(tmp, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0)
        return STASH_ERR_IO;
    if (n == 0) {
        close(fd);
        return STASH_OK;
    }
    if (stash_pwrite_full(fd, buf, n, (off_t)offset + OBJV2_HDR) == 0) {
        lh_note(tmp, buf, n, offset);
        rc = STASH_OK;
    }
    close(fd);
    return rc == STASH_OK ? STASH_OK : STASH_ERR_IO;
}

int
stash_circuit_abort(const char *bucket, const char *key, const char *tag)
{
    char tmp[1200];

    if (cir_tmp_path(tmp, sizeof tmp, bucket, key, tag) != 0)
        return STASH_ERR_INVAL;
    lh_drop(tmp);
    if (unlink(tmp) != 0 && errno != ENOENT)
        return STASH_ERR_IO;
    return STASH_OK;
}

int
stash_circuit_commit(const char *bucket, const char *key, const char *tag,
    const struct stash_meta *meta, const char *ctype, const char *disp,
    const char *cache, const char *enc, const void *extra, size_t extra_len)
{
    char obj[1024], tmp[1200];
    int fd = -1;

    if (meta == NULL)
        return STASH_ERR_INVAL;
    if (make_obj_path(obj, sizeof obj, bucket, key) != 0)
        return STASH_ERR_INVAL;
    if (mkdir_parents(obj) != 0)
        return STASH_ERR_IO;
    if (cir_tmp_path(tmp, sizeof tmp, bucket, key, tag) != 0)
        return STASH_ERR_INVAL;

    fd = open(tmp, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0)
        return STASH_ERR_IO;
    {
        struct stat st;
        uint64_t plen = 0;
        int prc;

        if (fstat(fd, &st) != 0) {
            close(fd);
            unlink(tmp);
            return STASH_ERR_IO;
        }
        if (st.st_size == 0) {
            if (ftruncate(fd, OBJV2_HDR) != 0) {
                close(fd);
                unlink(tmp);
                return STASH_ERR_IO;
            }
            plen = 0;
        } else if (st.st_size < OBJV2_HDR) {
            close(fd);
            unlink(tmp);
            return STASH_ERR_IO;
        } else {
            plen = (uint64_t)st.st_size - OBJV2_HDR;
        }
        {
            char root[41];
            const char *hex = NULL;

            if (lh_root(tmp, plen, root) == 0)
                hex = root;
            prc = stash_publish_inplace(bucket, key, fd, tmp, plen, meta,
                ctype, disp, cache, enc, extra, extra_len, hex);
        }
        lh_drop(tmp);
        close(fd);
        if (prc != STASH_OK)
            return prc;
    }
    stash_fs_trace("reply", "200", NULL);
    return STASH_OK;
}

/* One open file per GET. The sealed header is hashed once, then each
 * chunk is a pread of the span the client asked for. */
#define READ_HOLDS 64
struct read_hold {
    int used;
    int logged;
    int trusted;
    unsigned int xfer;
    int fd;
    int v2;
    uint64_t payload;
    uint64_t chunks;
    uint64_t verify_calls;
    uint64_t hashed;
    uint64_t pread_ns;
    uint64_t verify_ns;
    uint64_t send_ns;
    uint64_t forget_at;
    char bucket[256];
    char key[1024];
};
static struct read_hold read_holds[READ_HOLDS];

static uint64_t
mono_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static struct read_hold *
read_hold_find(unsigned int xfer)
{
    int i;

    for (i = 0; i < READ_HOLDS; i++) {
        if (read_holds[i].used && read_holds[i].xfer == xfer)
            return &read_holds[i];
    }
    return NULL;
}

static void
read_hold_log(struct read_hold *h)
{
    if (h == NULL || h->logged)
        return;
    fprintf(stderr,
        "stash: GET %s/%s bytes=%llu chunks=%llu verify_calls=%llu hashed=%llu verify_s=%.3f pread_s=%.3f send_s=%.3f\n",
        h->bucket, h->key,
        (unsigned long long)h->payload,
        (unsigned long long)h->chunks,
        (unsigned long long)h->verify_calls,
        (unsigned long long)h->hashed,
        (double)h->verify_ns / 1e9,
        (double)h->pread_ns / 1e9,
        (double)h->send_ns / 1e9);
    h->logged = 1;
}

static void
read_hold_drop(struct read_hold *h)
{
    if (h == NULL)
        return;
    if (h->fd >= 0)
        close(h->fd);
    memset(h, 0, sizeof *h);
    h->fd = -1;
}

static struct read_hold *
read_hold_new(unsigned int xfer)
{
    struct read_hold *h = read_hold_find(xfer);
    int i;

    if (h != NULL)
        return h;
    for (i = 0; i < READ_HOLDS; i++) {
        if (!read_holds[i].used) {
            memset(&read_holds[i], 0, sizeof read_holds[i]);
            read_holds[i].used = 1;
            read_holds[i].xfer = xfer;
            read_holds[i].fd = -1;
            return &read_holds[i];
        }
    }
    return NULL;
}

void
stash_circuit_read_send(unsigned int xfer, uint64_t ns)
{
    struct read_hold *h = read_hold_find(xfer);

    if (h != NULL)
        h->send_ns += ns;
}

void
stash_circuit_read_trust(unsigned int xfer)
{
    struct read_hold *h = read_hold_new(xfer);

    if (h != NULL)
        h->trusted = 1;
}

void
stash_circuit_read_end(unsigned int xfer)
{
    struct read_hold *h = read_hold_find(xfer);

    if (h == NULL)
        return;
    read_hold_log(h);
    read_hold_drop(h);
}

int
stash_circuit_pread(const char *bucket, const char *key,
    void *buf, size_t n, uint64_t offset, unsigned int xfer)
{
    struct read_hold *h;
    char obj[1024];
    off_t at;
    uint64_t t0;
    int rc;

    if (n == 0)
        return STASH_OK;
    if (buf == NULL)
        return STASH_ERR_INVAL;
    h = read_hold_find(xfer);
    if (h == NULL)
        h = read_hold_new(xfer);
    if (h == NULL)
        return STASH_ERR_NOMEM;
    if (h->fd < 0) {
        struct stat st;
        unsigned char mag[2];
        ssize_t nr;

        if (find_obj_path(obj, sizeof obj, bucket, key) != 0) {
            read_hold_drop(h);
            return STASH_ERR_NOTFOUND;
        }
        h->fd = open(obj, O_RDONLY | O_CLOEXEC);
        if (h->fd < 0) {
            read_hold_drop(h);
            return STASH_ERR_NOTFOUND;
        }
        snprintf(h->bucket, sizeof h->bucket, "%s", bucket);
        snprintf(h->key, sizeof h->key, "%s", key);
        if (fstat(h->fd, &st) != 0 || st.st_size < 0) {
            read_hold_drop(h);
            return STASH_ERR_IO;
        }
        h->payload = (uint64_t)st.st_size;
        nr = read(h->fd, mag, 2);
        if (nr == 2 && mag[0] == 'M' && (mag[1] == '2' || mag[1] == '3')) {
            if (!h->trusted) {
                uint64_t id;
                char hx[41], hh[41];

                t0 = mono_ns();
                rc = objv2_verify(h->fd, &id, hx, hh);
                h->verify_ns += mono_ns() - t0;
                h->verify_calls++;
                if (st.st_size >= OBJV2_HDR)
                    h->hashed += (uint64_t)st.st_size - OBJV2_HDR;
                if (rc != 0) {
                    read_hold_drop(h);
                    return STASH_ERR_CRC;
                }
            }
            h->v2 = 1;
            h->payload = (uint64_t)st.st_size - OBJV2_HDR;
        }
    }
    at = (off_t)offset + (h->v2 ? OBJV2_HDR : 0);
    t0 = mono_ns();
    rc = stash_pread_full(h->fd, buf, n, at);
    h->pread_ns += mono_ns() - t0;
    if (rc != 0)
        return STASH_ERR_IO;
    h->chunks++;
    if (offset - h->forget_at >= (uint64_t)64 * 1024 * 1024) {
        off_t base = h->v2 ? OBJV2_HDR : 0;
        stash_forget_read(h->fd, base + (off_t)h->forget_at,
            base + (off_t)offset);
        h->forget_at = offset;
    }
    if (offset + n >= h->payload)
        read_hold_log(h);
    return STASH_OK;
}