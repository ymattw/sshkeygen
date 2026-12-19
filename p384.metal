#include <metal_stdlib>
using namespace metal;

constant uint P384_P[12] = {
    0xffffffffu, 0x00000000u, 0x00000000u, 0xffffffffu,
    0xfffffffeu, 0xffffffffu, 0xffffffffu, 0xffffffffu,
    0xffffffffu, 0xffffffffu, 0xffffffffu, 0xffffffffu
};

constant char B64_ALPHA[64] = {
    'A','B','C','D','E','F','G','H','I','J','K','L','M','N','O','P',
    'Q','R','S','T','U','V','W','X','Y','Z','a','b','c','d','e','f',
    'g','h','i','j','k','l','m','n','o','p','q','r','s','t','u','v',
    'w','x','y','z','0','1','2','3','4','5','6','7','8','9','+','/'
};

struct P384Fe {
    uint v[12];
};

struct P384State {
    P384Fe x;
    P384Fe y;
    P384Fe z;
};

struct P384Params {
    uint num_threads;
    uint steps;
    uint tail_bytes;
    uint b64_len;
    uint num_targets;
    uint max_hits;
    uint pad[2];
    uint last_byte_mask[8];
    P384Fe gx_mont;
    P384Fe gy_mont;
};

struct TargetEntry {
    uint len;
    uint active;
    uchar bytes[64];
};

struct P384Hit {
    uint tid;
    uint step;
    uint target_idx;
    uint pad;
};

struct P384HitBuf {
    atomic_uint count;
    uint pad[3];
    P384Hit hits[1];
};

static inline P384Fe p384_add(P384Fe a, P384Fe b) {
    P384Fe s;
    ulong carry = 0;
    for (int i = 0; i < 12; i++) {
        ulong sum = (ulong)a.v[i] + (ulong)b.v[i] + carry;
        s.v[i] = (uint)sum;
        carry = sum >> 32;
    }
    P384Fe d;
    long borrow = 0;
    for (int i = 0; i < 12; i++) {
        long diff = (long)(ulong)s.v[i] - (long)(ulong)P384_P[i] - borrow;
        d.v[i] = (uint)diff;
        borrow = (diff < 0) ? 1 : 0;
    }
    return (carry != 0 || borrow == 0) ? d : s;
}

static inline P384Fe p384_sub(P384Fe a, P384Fe b) {
    P384Fe d;
    long borrow = 0;
    for (int i = 0; i < 12; i++) {
        long diff = (long)(ulong)a.v[i] - (long)(ulong)b.v[i] - borrow;
        d.v[i] = (uint)diff;
        borrow = (diff < 0) ? 1 : 0;
    }
    if (borrow != 0) {
        ulong carry = 0;
        for (int i = 0; i < 12; i++) {
            ulong sum = (ulong)d.v[i] + (ulong)P384_P[i] + carry;
            d.v[i] = (uint)sum;
            carry = sum >> 32;
        }
    }
    return d;
}

// One zero-multiply Montgomery reduction step: t = (t + t[0]*p) >> 32.
static inline void p384_mont_step(thread uint t[13], uint t13) {
    long m = (long)(ulong)t[0];
    long acc = (long)(ulong)t[1] + m;
    t[0] = (uint)acc;
    acc >>= 32;

    acc += (long)(ulong)t[2];
    t[1] = (uint)acc;
    acc >>= 32;

    acc += (long)(ulong)t[3] - m;
    t[2] = (uint)acc;
    acc >>= 32;

    acc += (long)(ulong)t[4] - m;
    t[3] = (uint)acc;
    acc >>= 32;

    for (int k = 4; k <= 10; k++) {
        acc += (long)(ulong)t[k + 1];
        t[k] = (uint)acc;
        acc >>= 32;
    }

    acc += (long)(ulong)t[12] + m;
    t[11] = (uint)acc;
    acc >>= 32;

    t[12] = (uint)((long)(ulong)t13 + acc);
}

static inline P384Fe p384_cond_sub(const thread uint t[13]) {
    P384Fe d;
    long borrow = 0;
    for (int i = 0; i < 12; i++) {
        long diff = (long)(ulong)t[i] - (long)(ulong)P384_P[i] - borrow;
        d.v[i] = (uint)diff;
        borrow = (diff < 0) ? 1 : 0;
    }
    if (t[12] != 0 || borrow == 0) {
        return d;
    }
    P384Fe r;
    for (int i = 0; i < 12; i++) r.v[i] = t[i];
    return r;
}

// CIOS Montgomery multiplication mod P-384 (12x32-bit limbs, zero-mul reduction).
static inline P384Fe p384_mul(P384Fe a, P384Fe b) {
    uint t[13];
    for (int i = 0; i < 13; i++) t[i] = 0;

    for (int i = 0; i < 12; i++) {
        ulong ai = (ulong)a.v[i];
        ulong carry = 0;
        for (int j = 0; j < 12; j++) {
            ulong prod = ai * (ulong)b.v[j] + (ulong)t[j] + carry;
            t[j] = (uint)prod;
            carry = prod >> 32;
        }
        ulong top = (ulong)t[12] + carry;
        t[12] = (uint)top;
        p384_mont_step(t, (uint)(top >> 32));
    }
    return p384_cond_sub(t);
}

static inline P384Fe p384_sqr(P384Fe a) {
    return p384_mul(a, a);
}

static inline P384Fe p384_sqr_n(P384Fe a, int n) {
    for (int i = 0; i < n; i++) a = p384_sqr(a);
    return a;
}

// Zero-multiply Montgomery exit (12 reduction steps, 0 multiplies).
static inline P384Fe p384_from_mont(P384Fe a) {
    uint t[13];
    for (int i = 0; i < 12; i++) t[i] = a.v[i];
    t[12] = 0;
    for (int k = 0; k < 12; k++) {
        p384_mont_step(t, 0u);
    }
    return p384_cond_sub(t);
}

// Branchless Fermat inversion: z^(p-2) mod p in Montgomery form.
static inline P384Fe p384_inv_mont(P384Fe z) {
    P384Fe x2 = p384_mul(p384_sqr(z), z);
    P384Fe x3 = p384_mul(p384_sqr(x2), z);
    P384Fe x6 = p384_mul(p384_sqr_n(x3, 3), x3);
    P384Fe x12 = p384_mul(p384_sqr_n(x6, 6), x6);
    P384Fe x15 = p384_mul(p384_sqr_n(x12, 3), x3);
    P384Fe x30 = p384_mul(p384_sqr_n(x15, 15), x15);
    P384Fe x32 = p384_mul(p384_sqr_n(x30, 2), x2);
    P384Fe x64 = p384_mul(p384_sqr_n(x32, 32), x32);
    P384Fe acc = p384_mul(p384_sqr_n(x64, 64), x64); // 128 ones

    acc = p384_mul(p384_sqr_n(acc, 64), x64);        // 192 ones
    acc = p384_mul(p384_sqr_n(acc, 32), x32);        // 224 ones
    acc = p384_mul(p384_sqr_n(acc, 30), x30);        // 254 ones
    acc = p384_mul(p384_sqr(acc), z);                // 255 ones
    acc = p384_sqr(acc);                             // + 1 zero (256 bits)
    acc = p384_mul(p384_sqr_n(acc, 32), x32);        // + 32 ones (288 bits)
    acc = p384_sqr_n(acc, 64);                       // + 64 zeros (352 bits)
    acc = p384_mul(p384_sqr_n(acc, 30), x30);        // + 30 ones (382 bits)
    acc = p384_sqr(acc);                             // + 1 zero (383 bits)
    acc = p384_mul(p384_sqr(acc), z);                // + 1 one (384 bits)
    return acc;
}

static inline P384State p384_add_affine_g(P384State p1, P384Fe gx, P384Fe gy) {
    P384Fe z1z1 = p384_sqr(p1.z);
    P384Fe u2 = p384_mul(gx, z1z1);
    P384Fe s2 = p384_mul(p384_mul(gy, p1.z), z1z1);
    P384Fe h = p384_sub(u2, p1.x);
    P384Fe hh = p384_sqr(h);
    P384Fe ii = p384_add(hh, hh);
    ii = p384_add(ii, ii);
    P384Fe j = p384_mul(h, ii);
    P384Fe r = p384_sub(s2, p1.y);
    r = p384_add(r, r);
    P384Fe v = p384_mul(p1.x, ii);

    P384State out;
    out.x = p384_sub(p384_sub(p384_sqr(r), j), p384_add(v, v));
    P384Fe y1j = p384_mul(p1.y, j);
    out.y = p384_sub(p384_mul(r, p384_sub(v, out.x)), p384_add(y1j, y1j));
    P384Fe z3 = p384_mul(p1.z, h);
    out.z = p384_add(z3, z3);
    return out;
}

__attribute__((noinline))
static void p384_check_targets(P384Fe yAff,
                               constant P384Params &params,
                               device const TargetEntry *targets,
                               device P384HitBuf *hitBuf,
                               uint tid, uint step) {
    uint tailBytes = params.tail_bytes;
    uint b64Len = params.b64_len;
    uchar raw[46];
    for (uint i = 0; i < tailBytes; i++) {
        uint k = tailBytes - 1u - i;
        raw[i] = (uchar)((yAff.v[k >> 2] >> ((k & 3u) * 8u)) & 0xffu);
    }

    uchar b64[64];
    uint pos = 0;
    uint groups = (tailBytes - 1u) / 3u;
    for (uint g = 0; g < groups; g++) {
        uint b0 = raw[g * 3u];
        uint b1 = raw[g * 3u + 1u];
        uint b2 = raw[g * 3u + 2u];
        b64[pos++] = (uchar)B64_ALPHA[b0 >> 2];
        b64[pos++] = (uchar)B64_ALPHA[((b0 & 3u) << 4) | (b1 >> 4)];
        b64[pos++] = (uchar)B64_ALPHA[((b1 & 15u) << 2) | (b2 >> 6)];
        b64[pos++] = (uchar)B64_ALPHA[b2 & 63u];
    }
    uint blast = raw[tailBytes - 1u];
    b64[pos++] = (uchar)B64_ALPHA[blast >> 2];
    b64[pos++] = (uchar)B64_ALPHA[(blast & 3u) << 4];

    for (uint ti = 0; ti < params.num_targets; ti++) {
        if (targets[ti].active == 0u) continue;
        uint tlen = targets[ti].len;
        bool ok = true;
        uint start = b64Len - tlen;
        for (uint c = 0; c < tlen; c++) {
            if (b64[start + c] != targets[ti].bytes[c]) {
                ok = false;
                break;
            }
        }
        if (ok) {
            uint slot = atomic_fetch_add_explicit(&hitBuf->count, 1u, memory_order_relaxed);
            if (slot < params.max_hits) {
                hitBuf->hits[slot].tid = tid;
                hitBuf->hits[slot].step = step;
                hitBuf->hits[slot].target_idx = ti;
            }
        }
    }
}

kernel void p384_search(
    constant P384Params &params       [[buffer(0)]],
    device const TargetEntry *targets [[buffer(1)]],
    device P384State *states          [[buffer(2)]],
    device P384Fe *scratch            [[buffer(3)]],
    device P384HitBuf *hitBuf         [[buffer(4)]],
    uint tid                          [[thread_position_in_grid]])
{
    uint numThreads = params.num_threads;
    if (tid >= numThreads) return;

    uint steps = params.steps;
    uint stride = numThreads;
    device P384Fe *ys = scratch;
    device P384Fe *zs = scratch + (ulong)steps * stride;
    device P384Fe *prods = scratch + (ulong)(2 * steps) * stride;

    P384Fe gx = params.gx_mont;
    P384Fe gy = params.gy_mont;
    P384State q = states[tid];
    P384Fe prod;

    for (uint s = 0; s < steps; s++) {
        ulong idx = (ulong)s * stride + tid;
        ys[idx] = q.y;
        zs[idx] = q.z;
        prod = (s == 0) ? q.z : p384_mul(prod, q.z);
        prods[idx] = prod;
        q = p384_add_affine_g(q, gx, gy);
    }
    states[tid] = q;

    P384Fe inv = p384_inv_mont(prod);

    for (int s = (int)steps - 1; s >= 0; s--) {
        ulong idx = (ulong)s * stride + tid;
        P384Fe zInv;
        if (s > 0) {
            zInv = p384_mul(inv, prods[(ulong)(s - 1) * stride + tid]);
            inv = p384_mul(inv, zs[idx]);
        } else {
            zInv = inv;
        }

        P384Fe zInv2 = p384_sqr(zInv);
        P384Fe zInv3 = p384_mul(zInv2, zInv);
        P384Fe yAff = p384_from_mont(p384_mul(ys[idx], zInv3));

        uint lastByte = yAff.v[0] & 0xffu;
        if (((params.last_byte_mask[lastByte >> 5] >> (lastByte & 31u)) & 1u) != 0u) {
            p384_check_targets(yAff, params, targets, hitBuf, tid, (uint)s);
        }
    }
}
