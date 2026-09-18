/*
 * libstash - Buffer pool implementation
 * ISC License
 */

#include "stash.h"
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

struct stash_bufpool {
    struct stash_buf *free_list;
    size_t buf_size;
    size_t count;
    size_t allocated;
    pthread_mutex_t lock;
};

struct stash_bufpool *stash_bufpool_create(size_t buf_size, size_t count) {
    struct stash_bufpool *pool = calloc(1, sizeof(*pool));
    if (!pool) return NULL;
    
    pool->buf_size = buf_size;
    pool->count = count;
    pthread_mutex_init(&pool->lock, NULL);
    
    /* Pre-allocate some buffers */
    for (size_t i = 0; i < count && i < 16; i++) {
        struct stash_buf *buf = calloc(1, sizeof(*buf));
        if (!buf) break;
        buf->data = malloc(buf_size);
        if (!buf->data) {
            free(buf);
            break;
        }
        buf->cap = buf_size;
        buf->next = pool->free_list;
        pool->free_list = buf;
        pool->allocated++;
    }
    
    return pool;
}

void stash_bufpool_destroy(struct stash_bufpool *pool) {
    if (!pool) return;
    struct stash_buf *buf = pool->free_list;
    while (buf) {
        struct stash_buf *next = buf->next;
        free(buf->data);
        free(buf);
        buf = next;
    }
    pthread_mutex_destroy(&pool->lock);
    free(pool);
}

struct stash_buf *stash_bufpool_get(struct stash_bufpool *pool) {
    if (!pool) return NULL;
    
    pthread_mutex_lock(&pool->lock);
    struct stash_buf *buf = pool->free_list;
    if (buf) {
        pool->free_list = buf->next;
        buf->next = NULL;
        buf->len = 0;
    } else if (pool->allocated < pool->count) {
        buf = calloc(1, sizeof(*buf));
        if (buf) {
            buf->data = malloc(pool->buf_size);
            if (buf->data) {
                buf->cap = pool->buf_size;
                pool->allocated++;
            } else {
                free(buf);
                buf = NULL;
            }
        }
    }
    pthread_mutex_unlock(&pool->lock);
    
    return buf;
}

void stash_bufpool_put(struct stash_bufpool *pool, struct stash_buf *buf) {
    if (!pool || !buf) return;
    
    pthread_mutex_lock(&pool->lock);
    buf->next = pool->free_list;
    pool->free_list = buf;
    pthread_mutex_unlock(&pool->lock);
}