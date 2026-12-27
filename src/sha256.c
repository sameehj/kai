/* SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
 * Minimal public-domain-style SHA-256 (FIPS 180-4), for the audit chain. */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
#endif
#include "internal.h"
#include <stdint.h>
#include <string.h>

typedef struct {
    uint32_t h[8];
    uint64_t len;
    uint8_t buf[64];
    size_t n;
} sha256_ctx;

static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

#define ROR(x,n) (((x)>>(n))|((x)<<(32-(n))))

static void sha256_block(sha256_ctx *c, const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[i*4]<<24 | (uint32_t)p[i*4+1]<<16 |
               (uint32_t)p[i*4+2]<<8 | (uint32_t)p[i*4+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i-15],7)^ROR(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1 = ROR(w[i-2],17)^ROR(w[i-2],19)^(w[i-2]>>10);
        w[i] = w[i-16]+s0+w[i-7]+s1;
    }
    uint32_t a=c->h[0],b=c->h[1],cc=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],h=c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROR(e,6)^ROR(e,11)^ROR(e,25);
        uint32_t ch = (e&f)^(~e&g);
        uint32_t t1 = h+S1+ch+K[i]+w[i];
        uint32_t S0 = ROR(a,2)^ROR(a,13)^ROR(a,22);
        uint32_t maj = (a&b)^(a&cc)^(b&cc);
        uint32_t t2 = S0+maj;
        h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d;
    c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}

static void sha256_init(sha256_ctx *c) {
    c->h[0]=0x6a09e667; c->h[1]=0xbb67ae85; c->h[2]=0x3c6ef372; c->h[3]=0xa54ff53a;
    c->h[4]=0x510e527f; c->h[5]=0x9b05688c; c->h[6]=0x1f83d9ab; c->h[7]=0x5be0cd19;
    c->len = 0; c->n = 0;
}

static void sha256_update(sha256_ctx *c, const void *data, size_t n) {
    const uint8_t *p = data;
    c->len += n;
    while (n) {
        size_t take = 64 - c->n;
        if (take > n) take = n;
        memcpy(c->buf + c->n, p, take);
        c->n += take; p += take; n -= take;
        if (c->n == 64) { sha256_block(c, c->buf); c->n = 0; }
    }
}

static void sha256_final(sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80;
    sha256_update(c, &pad, 1);
    uint8_t zero = 0;
    while (c->n != 56) sha256_update(c, &zero, 1);
    uint8_t lb[8];
    for (int i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - i*8));
    sha256_update(c, lb, 8);
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(c->h[i]>>24);
        out[i*4+1] = (uint8_t)(c->h[i]>>16);
        out[i*4+2] = (uint8_t)(c->h[i]>>8);
        out[i*4+3] = (uint8_t)(c->h[i]);
    }
}

void kai_sha256(const void *data, size_t n, uint8_t out[32]) {
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, data, n);
    sha256_final(&c, out);
}

void kai_sha256_hex(const void *data, size_t n, char out[65]) {
    uint8_t d[32];
    kai_sha256(data, n, d);
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) { out[i*2]=hx[d[i]>>4]; out[i*2+1]=hx[d[i]&15]; }
    out[64] = '\0';
}

/* SHA-256 of an open file, from its start. Remembered by the file's exact
 * version (device, inode, size, change time to the nanosecond: a change time
 * can't be set back), so a 50 MB program is read once. */
int kai_sha256_fd_hex(int fd, char out[65]) {
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    static struct { unsigned long long dev, ino; long long size, ct; char hex[65]; } seen[64];
    static unsigned next;
    struct stat st;
    out[0] = '\0';
    if (fstat(fd, &st) != 0) return 0;
#ifdef __APPLE__
    long long ct = (long long)st.st_ctimespec.tv_sec * 1000000000LL + st.st_ctimespec.tv_nsec;
#else
    long long ct = (long long)st.st_ctim.tv_sec * 1000000000LL + st.st_ctim.tv_nsec;
#endif
    pthread_mutex_lock(&mu);
    for (unsigned i = 0; i < 64; i++)
        if (seen[i].hex[0] && seen[i].ino == (unsigned long long)st.st_ino && seen[i].dev == (unsigned long long)st.st_dev &&
            seen[i].size == (long long)st.st_size && seen[i].ct == ct) memcpy(out, seen[i].hex, 65);
    pthread_mutex_unlock(&mu);
    if (out[0]) return 1;
    enum { CAP = 1 << 20 };
    unsigned char *b = malloc(CAP);
    if (!b) return 0;
    uint8_t d[32];
    off_t at = 0;
    ssize_t r;
#ifdef __APPLE__
    CC_SHA256_CTX c;
    CC_SHA256_Init(&c);
    while ((r = pread(fd, b, CAP, at)) > 0) { CC_SHA256_Update(&c, b, (CC_LONG)r); at += r; }
    CC_SHA256_Final(d, &c);
#else
    sha256_ctx c;
    sha256_init(&c);
    while ((r = pread(fd, b, CAP, at)) > 0) { sha256_update(&c, b, (size_t)r); at += r; }
    sha256_final(&c, d);
#endif
    free(b);
    if (r < 0 || at != st.st_size) return 0;
    for (int i = 0; i < 32; i++) snprintf(out + 2 * i, 3, "%02x", d[i]);
    pthread_mutex_lock(&mu);
    unsigned k = next++ % 64;
    seen[k].dev = (unsigned long long)st.st_dev; seen[k].ino = (unsigned long long)st.st_ino;
    seen[k].size = (long long)st.st_size; seen[k].ct = ct;
    memcpy(seen[k].hex, out, 65);
    pthread_mutex_unlock(&mu);
    return 1;
}
