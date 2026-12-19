#include <metal_stdlib>
using namespace metal;

constant ulong SHA512_K[80] = {
    0x428a2f98d728ae22UL, 0x7137449123ef65cdUL, 0xb5c0fbcfec4d3b2fUL, 0xe9b5dba58189dbbcUL,
    0x3956c25bf348b538UL, 0x59f111f1b605d019UL, 0x923f82a4af194f9bUL, 0xab1c5ed5da6d8118UL,
    0xd807aa98a3030242UL, 0x12835b0145706fbeUL, 0x243185be4ee4b28cUL, 0x550c7dc3d5ffb4e2UL,
    0x72be5d74f27b896fUL, 0x80deb1fe3b1696b1UL, 0x9bdc06a725c71235UL, 0xc19bf174cf692694UL,
    0xe49b69c19ef14ad2UL, 0xefbe4786384f25e3UL, 0x0fc19dc68b8cd5b5UL, 0x240ca1cc77ac9c65UL,
    0x2de92c6f592b0275UL, 0x4a7484aa6ea6e483UL, 0x5cb0a9dcbd41fbd4UL, 0x76f988da831153b5UL,
    0x983e5152ee66dfabUL, 0xa831c66d2db43210UL, 0xb00327c898fb213fUL, 0xbf597fc7beef0ee4UL,
    0xc6e00bf33da88fc2UL, 0xd5a79147930aa725UL, 0x06ca6351e003826fUL, 0x142929670a0e6e70UL,
    0x27b70a8546d22ffcUL, 0x2e1b21385c26c926UL, 0x4d2c6dfc5ac42aedUL, 0x53380d139d95b3dfUL,
    0x650a73548baf63deUL, 0x766a0abb3c77b2a8UL, 0x81c2c92e47edaee6UL, 0x92722c851482353bUL,
    0xa2bfe8a14cf10364UL, 0xa81a664bbc423001UL, 0xc24b8b70d0f89791UL, 0xc76c51a30654be30UL,
    0xd192e819d6ef5218UL, 0xd69906245565a910UL, 0xf40e35855771202aUL, 0x106aa07032bbd1b8UL,
    0x19a4c116b8d2d0c8UL, 0x1e376c085141ab53UL, 0x2748774cdf8eeb99UL, 0x34b0bcb5e19b48a8UL,
    0x391c0cb3c5c95a63UL, 0x4ed8aa4ae3418acbUL, 0x5b9cca4f7763e373UL, 0x682e6ff3d6b2b8a3UL,
    0x748f82ee5defb2fcUL, 0x78a5636f43172f60UL, 0x84c87814a1f0ab72UL, 0x8cc702081a6439ecUL,
    0x90befffa23631e28UL, 0xa4506cebde82bde9UL, 0xbef9a3f7b2c67915UL, 0xc67178f2e372532bUL,
    0xca273eceea26619cUL, 0xd186b8c721c0c207UL, 0xeada7dd6cde0eb1eUL, 0xf57d4f7fee6ed178UL,
    0x06f067aa72176fbaUL, 0x0a637dc5a2c898a6UL, 0x113f9804bef90daeUL, 0x1b710b35131c471bUL,
    0x28db77f523047d84UL, 0x32caab7b40c72493UL, 0x3c9ebe0a15c9bebcUL, 0x431d67c49c100d4cUL,
    0x4cc5d4becb3e42b6UL, 0x597f299cfc657e2aUL, 0x5fcb6fab3ad6faecUL, 0x6c44198c4a475817UL
};

constant char B64_ALPHA[64] = {
    'A','B','C','D','E','F','G','H','I','J','K','L','M','N','O','P',
    'Q','R','S','T','U','V','W','X','Y','Z','a','b','c','d','e','f',
    'g','h','i','j','k','l','m','n','o','p','q','r','s','t','u','v',
    'w','x','y','z','0','1','2','3','4','5','6','7','8','9','+','/'
};

static inline ulong rotr64(ulong x, uint n) {
    return (x >> n) | (x << (64u - n));
}

// Single-block SHA-512 for a 32-byte Ed25519 seed, outputting the first 32 bytes.
static inline void sha512_32(const thread uchar in[32], thread uchar out[32]) {
    ulong w[16];
    for (int i = 0; i < 4; i++) {
        int o = i * 8;
        w[i] = ((ulong)in[o] << 56) | ((ulong)in[o + 1] << 48) |
               ((ulong)in[o + 2] << 40) | ((ulong)in[o + 3] << 32) |
               ((ulong)in[o + 4] << 24) | ((ulong)in[o + 5] << 16) |
               ((ulong)in[o + 6] << 8) | (ulong)in[o + 7];
    }
    w[4] = 0x8000000000000000UL;
    for (int i = 5; i < 15; i++) w[i] = 0UL;
    w[15] = 256UL;

    ulong a = 0x6a09e667f3bcc908UL;
    ulong b = 0xbb67ae8584caa73bUL;
    ulong c = 0x3c6ef372fe94f82bUL;
    ulong d = 0xa54ff53a5f1d36f1UL;
    ulong e = 0x510e527fade682d1UL;
    ulong f = 0x9b05688c2b3e6c1fUL;
    ulong g = 0x1f83d9abfb41bd6bUL;
    ulong h = 0x5be0cd19137e2179UL;

    for (int i = 0; i < 80; i++) {
        ulong wi;
        if (i < 16) {
            wi = w[i];
        } else {
            ulong w15 = w[(i - 15) & 15];
            ulong w2 = w[(i - 2) & 15];
            ulong s0 = rotr64(w15, 1) ^ rotr64(w15, 8) ^ (w15 >> 7);
            ulong s1 = rotr64(w2, 19) ^ rotr64(w2, 61) ^ (w2 >> 6);
            wi = w[(i - 16) & 15] + s0 + w[(i - 7) & 15] + s1;
            w[i & 15] = wi;
        }
        ulong S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        ulong ch = (e & f) ^ ((~e) & g);
        ulong t1 = h + S1 + ch + SHA512_K[i] + wi;
        ulong S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        ulong maj = (a & b) ^ (a & c) ^ (b & c);
        ulong t2 = S0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    ulong hs[4] = {
        0x6a09e667f3bcc908UL + a,
        0xbb67ae8584caa73bUL + b,
        0x3c6ef372fe94f82bUL + c,
        0xa54ff53a5f1d36f1UL + d
    };
    for (int i = 0; i < 4; i++) {
        int o = i * 8;
        ulong v = hs[i];
        out[o]     = (uchar)(v >> 56);
        out[o + 1] = (uchar)(v >> 48);
        out[o + 2] = (uchar)(v >> 40);
        out[o + 3] = (uchar)(v >> 32);
        out[o + 4] = (uchar)(v >> 24);
        out[o + 5] = (uchar)(v >> 16);
        out[o + 6] = (uchar)(v >> 8);
        out[o + 7] = (uchar)v;
    }
}

// GF(2^255 - 19) in 8 little-endian uint32 limbs (mod 2^256 - 38).
struct Fe {
    uint v[8];
};

struct EdAffineNiels {
    Fe yPlusX;
    Fe yMinusX;
    Fe t2d;
};

struct EdExtPoint {
    Fe x;
    Fe y;
    Fe z;
    Fe t;
};

struct EdSeed {
    uchar b[32];
};

struct EdParams {
    uint num_threads;
    uint steps;
    uint tail_bytes;      // 3, 6, ..., 33
    uint b64_len;         // 4, 8, ..., 44
    uint num_targets;
    uint max_hits;
    uint mldsa_last_byte; // mldsa44_pk[1311]
    uint pad;
    uint last_byte_mask[8];
    uint y_last7_mask[4];
};

struct TargetEntry {
    uint len;
    uint active;
    uchar bytes[64];
};

struct EdHit {
    uchar seed[32];
    uint target_idx;
    uint pad[3];
};

struct EdHitBuf {
    atomic_uint count;
    uint pad[3];
    EdHit hits[1];
};

static inline Fe fe_add(Fe a, Fe b) {
    Fe r;
    ulong c = 0;
    for (int i = 0; i < 8; i++) {
        ulong s = (ulong)a.v[i] + (ulong)b.v[i] + c;
        r.v[i] = (uint)s;
        c = s >> 32;
    }
    if (c != 0) {
        ulong cc = 38UL;
        for (int i = 0; i < 8; i++) {
            ulong s = (ulong)r.v[i] + cc;
            r.v[i] = (uint)s;
            cc = s >> 32;
        }
        r.v[0] += (uint)cc * 38u;
    }
    return r;
}

static inline Fe fe_sub(Fe a, Fe b) {
    Fe r;
    long br = 0;
    for (int i = 0; i < 8; i++) {
        long d = (long)(ulong)a.v[i] - (long)(ulong)b.v[i] - br;
        r.v[i] = (uint)d;
        br = (d < 0) ? 1 : 0;
    }
    if (br != 0) {
        long bb = 38;
        for (int i = 0; i < 8; i++) {
            long d = (long)(ulong)r.v[i] - bb;
            r.v[i] = (uint)d;
            bb = (d < 0) ? 1 : 0;
        }
        r.v[0] -= (uint)bb * 38u;
    }
    return r;
}

static inline Fe fe_reduce_16(thread uint t[16]) {
    ulong carry = 0;
    for (int i = 0; i < 8; i++) {
        ulong prod = (ulong)t[i + 8] * 38UL + (ulong)t[i] + carry;
        t[i] = (uint)prod;
        carry = prod >> 32;
    }

    ulong cc = carry * 38UL;
    for (int i = 0; i < 8; i++) {
        ulong s = (ulong)t[i] + cc;
        t[i] = (uint)s;
        cc = s >> 32;
    }
    t[0] += (uint)cc * 38u;

    Fe r;
    for (int i = 0; i < 8; i++) r.v[i] = t[i];
    return r;
}

static inline Fe fe_mul(Fe a, Fe b) {
    uint t[16];
    for (int i = 0; i < 16; i++) t[i] = 0u;

    for (int i = 0; i < 8; i++) {
        ulong ai = (ulong)a.v[i];
        ulong carry = 0;
        for (int j = 0; j < 8; j++) {
            ulong prod = ai * (ulong)b.v[j] + (ulong)t[i + j] + carry;
            t[i + j] = (uint)prod;
            carry = prod >> 32;
        }
        t[i + 8] = (uint)carry;
    }
    return fe_reduce_16(t);
}

static inline Fe fe_sq(Fe a) {
    uint t[16];
    for (int i = 0; i < 16; i++) t[i] = 0u;

    for (int i = 0; i < 7; i++) {
        ulong ai = (ulong)a.v[i];
        ulong carry = 0;
        for (int j = i + 1; j < 8; j++) {
            ulong prod = ai * (ulong)a.v[j] + (ulong)t[i + j] + carry;
            t[i + j] = (uint)prod;
            carry = prod >> 32;
        }
        t[i + 8] = (uint)carry;
    }

    uint c = 0u;
    for (int i = 1; i < 15; i++) {
        uint v = t[i];
        t[i] = (v << 1) | c;
        c = v >> 31;
    }
    t[15] = c;

    ulong carry = 0;
    for (int i = 0; i < 8; i++) {
        ulong ai = (ulong)a.v[i];
        ulong sq = ai * ai;
        ulong s0 = (ulong)t[2 * i] + (uint)sq + carry;
        t[2 * i] = (uint)s0;
        ulong s1 = (ulong)t[2 * i + 1] + (sq >> 32) + (s0 >> 32);
        t[2 * i + 1] = (uint)s1;
        carry = s1 >> 32;
    }
    return fe_reduce_16(t);
}

static inline Fe fe_sq_n(Fe a, int n) {
    for (int i = 0; i < n; i++) a = fe_sq(a);
    return a;
}

static inline Fe fe_inv(Fe z) {
    Fe t0 = fe_sq(z);
    Fe t1 = fe_sq(fe_sq(t0));
    t1 = fe_mul(z, t1);
    t0 = fe_mul(t0, t1);
    Fe t2 = fe_sq(t0);
    t1 = fe_mul(t1, t2);
    t2 = fe_sq_n(t1, 5);
    t1 = fe_mul(t2, t1);
    t2 = fe_sq_n(t1, 10);
    t2 = fe_mul(t2, t1);
    Fe t3 = fe_sq_n(t2, 20);
    t2 = fe_mul(t3, t2);
    t2 = fe_sq_n(t2, 10);
    t1 = fe_mul(t2, t1);
    t2 = fe_sq_n(t1, 50);
    t2 = fe_mul(t2, t1);
    t3 = fe_sq_n(t2, 100);
    t2 = fe_mul(t3, t2);
    t2 = fe_sq_n(t2, 50);
    t1 = fe_mul(t2, t1);
    t1 = fe_sq_n(t1, 5);
    return fe_mul(t1, t0);
}

// Canonical reduction to [0, 2^255 - 19).
static inline Fe fe_reduce(Fe a) {
    uint hi = a.v[7] >> 31;
    a.v[7] &= 0x7fffffffu;
    ulong c = (ulong)(hi * 19u);
    for (int i = 0; i < 8; i++) {
        ulong s = (ulong)a.v[i] + c;
        a.v[i] = (uint)s;
        c = s >> 32;
    }
    Fe d;
    long br = 0;
    for (int i = 0; i < 8; i++) {
        uint pi = (i == 0) ? 0xffffffedu : ((i == 7) ? 0x7fffffffu : 0xffffffffu);
        long diff = (long)(ulong)a.v[i] - (long)(ulong)pi - br;
        d.v[i] = (uint)diff;
        br = (diff < 0) ? 1 : 0;
    }
    return (br == 0) ? d : a;
}

static inline EdExtPoint ed_add_sub_niels(EdExtPoint p, EdAffineNiels q, bool neg) {
    Fe ym = neg ? q.yPlusX : q.yMinusX;
    Fe yp = neg ? q.yMinusX : q.yPlusX;
    Fe a = fe_mul(fe_sub(p.y, p.x), ym);
    Fe b = fe_mul(fe_add(p.y, p.x), yp);
    Fe c = fe_mul(p.t, q.t2d);
    Fe d = fe_add(p.z, p.z);
    Fe e = fe_sub(b, a);
    Fe f = neg ? fe_add(d, c) : fe_sub(d, c);
    Fe g = neg ? fe_sub(d, c) : fe_add(d, c);
    Fe h = fe_add(b, a);
    EdExtPoint r;
    r.x = fe_mul(e, f);
    r.y = fe_mul(g, h);
    r.t = fe_mul(e, h);
    r.z = fe_mul(f, g);
    return r;
}

static inline EdExtPoint ed_scalarmult_base(const thread uchar seed[32],
                                            device const EdAffineNiels *table) {
    uchar h[32];
    sha512_32(seed, h);
    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;

    short digits[32];
    int carry = 0;
    for (int i = 0; i < 31; i++) {
        int v = (int)h[i] + carry;
        if (v >= 128) {
            digits[i] = (short)(v - 256);
            carry = 1;
        } else {
            digits[i] = (short)v;
            carry = 0;
        }
    }
    digits[31] = (short)((int)h[31] + carry);

    EdAffineNiels q31 = table[31 * 128 + (digits[31] - 1)];
    Fe diff = fe_sub(q31.yPlusX, q31.yMinusX);
    Fe sum  = fe_add(q31.yPlusX, q31.yMinusX);
    EdExtPoint p;
    p.x = fe_add(diff, diff);
    p.y = fe_add(sum, sum);
    p.t = fe_mul(diff, sum);
    p.z.v[0] = 4u;
    for (int i = 1; i < 8; i++) p.z.v[i] = 0u;

    for (int i = 0; i < 31; i++) {
        int d = (int)digits[i];
        if (d != 0) {
            bool neg = (d < 0);
            int mag = neg ? -d : d;
            p = ed_add_sub_niels(p, table[i * 128 + (mag - 1)], neg);
        }
    }
    return p;
}

__attribute__((noinline))
static void ed25519_check_targets(Fe yRed, Fe xProj, Fe zInv,
                                  constant EdParams &params,
                                  device const TargetEntry *targets,
                                  const thread uchar baseSeed[32],
                                  ulong hitCtr,
                                  device EdHitBuf *hitBuf) {
    Fe xRed = fe_reduce(fe_mul(xProj, zInv));
    uchar pub[32];
    for (int i = 0; i < 8; i++) {
        uint w = yRed.v[i];
        pub[i * 4 + 0] = (uchar)(w);
        pub[i * 4 + 1] = (uchar)(w >> 8);
        pub[i * 4 + 2] = (uchar)(w >> 16);
        pub[i * 4 + 3] = (uchar)(w >> 24);
    }
    pub[31] |= (uchar)((xRed.v[0] & 1u) << 7);

    uint lastByte = (uint)pub[31];
    if (((params.last_byte_mask[lastByte >> 5] >> (lastByte & 31u)) & 1u) == 0u) {
        return;
    }

    uint tailBytes = params.tail_bytes;
    uint b64Len = params.b64_len;
    uchar raw[33];
    if (tailBytes == 33u) {
        raw[0] = (uchar)params.mldsa_last_byte;
        for (uint i = 0; i < 32u; i++) raw[1u + i] = pub[i];
    } else {
        uint startPub = 32u - tailBytes;
        for (uint i = 0; i < tailBytes; i++) raw[i] = pub[startPub + i];
    }

    uchar b64[44];
    uint pos = 0;
    uint groups = tailBytes / 3u;
    for (uint g = 0; g < groups; g++) {
        uint b0 = raw[g * 3u];
        uint b1 = raw[g * 3u + 1u];
        uint b2 = raw[g * 3u + 2u];
        b64[pos++] = (uchar)B64_ALPHA[b0 >> 2];
        b64[pos++] = (uchar)B64_ALPHA[((b0 & 3u) << 4) | (b1 >> 4)];
        b64[pos++] = (uchar)B64_ALPHA[((b1 & 15u) << 2) | (b2 >> 6)];
        b64[pos++] = (uchar)B64_ALPHA[b2 & 63u];
    }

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
                for (int i = 0; i < 8; i++) hitBuf->hits[slot].seed[i] = (uchar)(hitCtr >> (i * 8));
                for (int i = 8; i < 32; i++) hitBuf->hits[slot].seed[i] = baseSeed[i];
                hitBuf->hits[slot].target_idx = ti;
            }
        }
    }
}

kernel void ed25519_search(
    constant EdParams &params         [[buffer(0)]],
    device const TargetEntry *targets [[buffer(1)]],
    device const EdAffineNiels *table [[buffer(2)]],
    device EdSeed *seeds              [[buffer(3)]],
    device Fe *scratch                [[buffer(4)]],
    device EdHitBuf *hitBuf           [[buffer(5)]],
    uint tid                          [[thread_position_in_grid]])
{
    uint numThreads = params.num_threads;
    if (tid >= numThreads) return;

    uint steps = params.steps;
    uint stride = numThreads;
    device Fe *xs    = scratch;
    device Fe *ys    = scratch + (ulong)steps * stride;
    device Fe *zs    = scratch + (ulong)(2 * steps) * stride;
    device Fe *prods = scratch + (ulong)(3 * steps) * stride;

    uchar seed[32];
    EdSeed s0 = seeds[tid];
    for (int i = 0; i < 32; i++) seed[i] = s0.b[i];

    ulong baseCtr = 0;
    for (int i = 0; i < 8; i++) baseCtr |= ((ulong)seed[i]) << (i * 8);

    Fe prod;
    for (uint s = 0; s < steps; s++) {
        ulong cur = baseCtr + s;
        for (int i = 0; i < 8; i++) seed[i] = (uchar)(cur >> (i * 8));

        EdExtPoint p = ed_scalarmult_base(seed, table);
        ulong idx = (ulong)s * stride + tid;
        xs[idx] = p.x;
        ys[idx] = p.y;
        zs[idx] = p.z;
        prod = (s == 0) ? p.z : fe_mul(prod, p.z);
        prods[idx] = prod;
    }

    ulong nextCtr = baseCtr + steps;
    for (int i = 0; i < 8; i++) s0.b[i] = (uchar)(nextCtr >> (i * 8));
    seeds[tid] = s0;

    Fe inv = fe_inv(prod);

    for (int s = (int)steps - 1; s >= 0; s--) {
        ulong idx = (ulong)s * stride + tid;
        Fe zInv;
        if (s > 0) {
            zInv = fe_mul(inv, prods[(ulong)(s - 1) * stride + tid]);
            inv = fe_mul(inv, zs[idx]);
        } else {
            zInv = inv;
        }

        Fe yRed = fe_reduce(fe_mul(ys[idx], zInv));
        uint y7 = (yRed.v[7] >> 24) & 0x7fu;
        if (((params.y_last7_mask[y7 >> 5] >> (y7 & 31u)) & 1u) != 0u) {
            ed25519_check_targets(yRed, xs[idx], zInv, params, targets, seed, baseCtr + (uint)s, hitBuf);
        }
    }
}
