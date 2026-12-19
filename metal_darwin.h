#ifndef METAL_DARWIN_H
#define METAL_DARWIN_H

#include <stddef.h>
#include <stdint.h>

typedef struct metal_ctx metal_ctx_t;
typedef struct metal_buf metal_buf_t;

enum {
	METAL_KERNEL_P384 = 0,
	METAL_KERNEL_ED25519 = 1,
};

metal_ctx_t *metal_init(const char *p384_src, const char *ed25519_src,
                        char *dev_name, size_t dev_name_len,
                        int *gpu_cores, char *err_buf, size_t err_len);
void metal_destroy(metal_ctx_t *ctx);

metal_buf_t *metal_alloc_buf(metal_ctx_t *ctx, size_t size);
void *metal_buf_ptr(metal_buf_t *buf);
void metal_free_buf(metal_buf_t *buf);

int metal_dispatch(metal_ctx_t *ctx, int kernel_id,
                   metal_buf_t **bufs, int nbufs,
                   uint32_t total_threads, uint32_t tg_size,
                   char *err_buf, size_t err_len);

#endif
