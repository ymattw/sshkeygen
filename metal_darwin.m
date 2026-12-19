//go:build darwin && cgo

#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <Metal/Metal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "metal_darwin.h"

struct metal_ctx {
	id<MTLDevice> device;
	id<MTLCommandQueue> queue;
	id<MTLComputePipelineState> pipelines[2];
};

struct metal_buf {
	id<MTLBuffer> buffer;
};

static int query_gpu_core_count(void) {
	io_iterator_t iter = 0;
	if (IOServiceGetMatchingServices(kIOMainPortDefault,
	                                 IOServiceMatching("IOAccelerator"),
	                                 &iter) != KERN_SUCCESS) {
		return 0;
	}
	int cores = 0;
	io_object_t svc;
	while ((svc = IOIteratorNext(iter)) != 0) {
		CFTypeRef prop = IORegistryEntryCreateCFProperty(
		    svc, CFSTR("gpu-core-count"), kCFAllocatorDefault, 0);
		if (prop != NULL) {
			if (CFGetTypeID(prop) == CFNumberGetTypeID()) {
				int val = 0;
				if (CFNumberGetValue((CFNumberRef)prop, kCFNumberIntType, &val) && val > 0) {
					cores = val;
				}
			}
			CFRelease(prop);
		}
		IOObjectRelease(svc);
		if (cores > 0) {
			break;
		}
	}
	IOObjectRelease(iter);
	return cores;
}

static id<MTLComputePipelineState> compile_kernel(id<MTLDevice> dev,
                                                  const char *src,
                                                  const char *fn_name,
                                                  char *err_buf,
                                                  size_t err_len) {
	NSError *err = nil;
	NSString *source = [NSString stringWithUTF8String:src];
	id<MTLLibrary> lib = [dev newLibraryWithSource:source options:nil error:&err];
	if (lib == nil) {
		snprintf(err_buf, err_len, "compile %s: %s", fn_name,
		         err ? [[err localizedDescription] UTF8String] : "unknown error");
		return nil;
	}
	id<MTLFunction> fn = [lib newFunctionWithName:[NSString stringWithUTF8String:fn_name]];
	if (fn == nil) {
		snprintf(err_buf, err_len, "missing kernel function %s", fn_name);
		return nil;
	}
	id<MTLComputePipelineState> pso = [dev newComputePipelineStateWithFunction:fn error:&err];
	if (pso == nil) {
		snprintf(err_buf, err_len, "pipeline %s: %s", fn_name,
		         err ? [[err localizedDescription] UTF8String] : "unknown error");
		return nil;
	}
	return pso;
}

metal_ctx_t *metal_init(const char *p384_src, const char *ed25519_src,
                        char *dev_name, size_t dev_name_len,
                        int *gpu_cores, char *err_buf, size_t err_len) {
	@autoreleasepool {
		id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
		if (dev == nil) {
			snprintf(err_buf, err_len, "no Metal device available");
			return NULL;
		}
		id<MTLCommandQueue> queue = [dev newCommandQueue];
		if (queue == nil) {
			snprintf(err_buf, err_len, "failed to create Metal command queue");
			return NULL;
		}
		id<MTLComputePipelineState> p384 =
		    compile_kernel(dev, p384_src, "p384_search", err_buf, err_len);
		if (p384 == nil) {
			return NULL;
		}
		id<MTLComputePipelineState> ed25519 =
		    compile_kernel(dev, ed25519_src, "ed25519_search", err_buf, err_len);
		if (ed25519 == nil) {
			return NULL;
		}

		if (dev_name && dev_name_len > 0) {
			snprintf(dev_name, dev_name_len, "%s", [[dev name] UTF8String]);
		}
		if (gpu_cores) {
			*gpu_cores = query_gpu_core_count();
		}

		metal_ctx_t *ctx = calloc(1, sizeof(metal_ctx_t));
		ctx->device = dev;
		ctx->queue = queue;
		ctx->pipelines[METAL_KERNEL_P384] = p384;
		ctx->pipelines[METAL_KERNEL_ED25519] = ed25519;
		return ctx;
	}
}

void metal_destroy(metal_ctx_t *ctx) {
	if (!ctx) return;
	@autoreleasepool {
		ctx->pipelines[0] = nil;
		ctx->pipelines[1] = nil;
		ctx->queue = nil;
		ctx->device = nil;
		free(ctx);
	}
}

metal_buf_t *metal_alloc_buf(metal_ctx_t *ctx, size_t size) {
	@autoreleasepool {
		if (size == 0) size = 16;
		id<MTLBuffer> b = [ctx->device newBufferWithLength:size
		                                           options:MTLResourceStorageModeShared];
		if (b == nil) return NULL;
		metal_buf_t *mb = calloc(1, sizeof(metal_buf_t));
		mb->buffer = b;
		return mb;
	}
}

void *metal_buf_ptr(metal_buf_t *buf) {
	return [buf->buffer contents];
}

void metal_free_buf(metal_buf_t *buf) {
	if (!buf) return;
	@autoreleasepool {
		buf->buffer = nil;
		free(buf);
	}
}

int metal_dispatch(metal_ctx_t *ctx, int kernel_id,
                   metal_buf_t **bufs, int nbufs,
                   uint32_t total_threads, uint32_t tg_size,
                   char *err_buf, size_t err_len) {
	@autoreleasepool {
		id<MTLComputePipelineState> pso = ctx->pipelines[kernel_id];
		NSUInteger maxTG = [pso maxTotalThreadsPerThreadgroup];
		if (tg_size == 0 || tg_size > maxTG) {
			tg_size = (uint32_t)maxTG;
		}
		if (tg_size > total_threads) {
			tg_size = total_threads;
		}

		id<MTLCommandBuffer> cmd = [ctx->queue commandBuffer];
		id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
		[enc setComputePipelineState:pso];
		for (int i = 0; i < nbufs; i++) {
			[enc setBuffer:bufs[i]->buffer offset:0 atIndex:i];
		}
		MTLSize grid = MTLSizeMake(total_threads, 1, 1);
		MTLSize group = MTLSizeMake(tg_size, 1, 1);
		[enc dispatchThreads:grid threadsPerThreadgroup:group];
		[enc endEncoding];
		[cmd commit];
		[cmd waitUntilCompleted];

		if ([cmd status] == MTLCommandBufferStatusError) {
			NSError *err = [cmd error];
			snprintf(err_buf, err_len, "GPU command failed: %s",
			         err ? [[err localizedDescription] UTF8String] : "unknown error");
			return -1;
		}
		return 0;
	}
}
