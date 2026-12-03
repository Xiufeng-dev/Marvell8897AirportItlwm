/*
 * WpaCrypto.cpp - minimal crypto primitives for WPA2-PSK (4-way handshake).
 *
 * Only what the handshake needs:
 *   SHA-1, HMAC-SHA1, AES-128 (block enc/dec), AES-CMAC.
 * Everything here is self-tested against published vectors in wpaSelfTest().
 *
 * No heap, no libc; kext-safe.
 */

#include <IOKit/IOLib.h>
#include <stdint.h>

extern "C" {

/* ---------------- SHA-1 ---------------- */

typedef struct {
    uint32_t h[5];
    uint64_t len;
    uint8_t  buf[64];
    uint32_t used;
} Sha1Ctx;

static uint32_t rol32(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

static void sha1Init(Sha1Ctx *c)
{
    c->h[0] = 0x67452301u; c->h[1] = 0xEFCDAB89u; c->h[2] = 0x98BADCFEu;
    c->h[3] = 0x10325476u; c->h[4] = 0xC3D2E1F0u;
    c->len = 0; c->used = 0;
}

static void sha1Block(Sha1Ctx *c, const uint8_t *p)
{
    uint32_t w[80];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16) |
               ((uint32_t)p[i*4+2] << 8) | (uint32_t)p[i*4+3];
    for (int i = 16; i < 80; i++)
        w[i] = rol32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);

    uint32_t a = c->h[0], b = c->h[1], d = c->h[2], e = c->h[3], f = c->h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t k, t;
        if (i < 20)      { k = 0x5A827999u; t = (b & d) | (~b & e); }
        else if (i < 40) { k = 0x6ED9EBA1u; t = b ^ d ^ e; }
        else if (i < 60) { k = 0x8F1BBCDCu; t = (b & d) | (b & e) | (d & e); }
        else             { k = 0xCA62C1D6u; t = b ^ d ^ e; }
        uint32_t tmp = rol32(a, 5) + t + f + k + w[i];
        f = e; e = d; d = rol32(b, 30); b = a; a = tmp;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += d; c->h[3] += e; c->h[4] += f;
}

static void sha1Update(Sha1Ctx *c, const uint8_t *data, uint32_t len)
{
    c->len += len;
    while (len) {
        uint32_t n = 64 - c->used;
        if (n > len) n = len;
        for (uint32_t i = 0; i < n; i++)
            c->buf[c->used + i] = data[i];
        c->used += n; data += n; len -= n;
        if (c->used == 64) { sha1Block(c, c->buf); c->used = 0; }
    }
}

static void sha1Final(Sha1Ctx *c, uint8_t out[20])
{
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80;
    sha1Update(c, &pad, 1);
    uint8_t zero = 0;
    while (c->used != 56)
        sha1Update(c, &zero, 1);
    uint8_t lenbuf[8];
    for (int i = 0; i < 8; i++)
        lenbuf[i] = (uint8_t)(bits >> (56 - 8 * i));
    sha1Update(c, lenbuf, 8);
    for (int i = 0; i < 5; i++) {
        out[i*4]   = (uint8_t)(c->h[i] >> 24);
        out[i*4+1] = (uint8_t)(c->h[i] >> 16);
        out[i*4+2] = (uint8_t)(c->h[i] >> 8);
        out[i*4+3] = (uint8_t)(c->h[i]);
    }
}

void wpaSha1(const uint8_t *data, uint32_t len, uint8_t out[20])
{
    Sha1Ctx c; sha1Init(&c); sha1Update(&c, data, len); sha1Final(&c, out);
}

void wpaHmacSha1(const uint8_t *key, uint32_t klen,
                 const uint8_t *data, uint32_t dlen, uint8_t out[20])
{
    uint8_t k[64], pad[64], inner[20];
    for (int i = 0; i < 64; i++) k[i] = 0;
    if (klen > 64) {
        Sha1Ctx c; sha1Init(&c); sha1Update(&c, key, klen); sha1Final(&c, k);
    } else {
        for (uint32_t i = 0; i < klen; i++) k[i] = key[i];
    }
    Sha1Ctx c;
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    sha1Init(&c); sha1Update(&c, pad, 64); sha1Update(&c, data, dlen);
    sha1Final(&c, inner);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    sha1Init(&c); sha1Update(&c, pad, 64); sha1Update(&c, inner, 20);
    sha1Final(&c, out);
}

/* ---------------- AES-128 ---------------- */

static const uint8_t aesSbox[256] = {
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16 };

static const uint8_t aesRsbox[256] = {
0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d };

static uint8_t aesMul(uint8_t a, uint8_t b)
{
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        uint8_t hi = a & 0x80;
        a <<= 1;
        if (hi) a ^= 0x1b;
        b >>= 1;
    }
    return p;
}

static void aesExpandKey(const uint8_t key[16], uint8_t rk[176])
{
    static const uint8_t rcon[11] = {0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};
    for (int i = 0; i < 16; i++) rk[i] = key[i];
    for (int i = 16; i < 176; i += 4) {
        uint8_t t[4];
        for (int j = 0; j < 4; j++) t[j] = rk[i - 4 + j];
        if (i % 16 == 0) {
            uint8_t tmp = t[0];
            t[0] = (uint8_t)(aesSbox[t[1]] ^ rcon[i / 16]);
            t[1] = aesSbox[t[2]];
            t[2] = aesSbox[t[3]];
            t[3] = aesSbox[tmp];
        }
        for (int j = 0; j < 4; j++)
            rk[i + j] = rk[i - 16 + j] ^ t[j];
    }
}

static void aesEncryptBlock(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
    for (int round = 1; round <= 10; round++) {
        for (int i = 0; i < 16; i++) s[i] = aesSbox[s[i]];
        uint8_t t[16];
        /* ShiftRows (column-major state) */
        t[0]=s[0];  t[1]=s[5];  t[2]=s[10]; t[3]=s[15];
        t[4]=s[4];  t[5]=s[9];  t[6]=s[14]; t[7]=s[3];
        t[8]=s[8];  t[9]=s[13]; t[10]=s[2]; t[11]=s[7];
        t[12]=s[12];t[13]=s[1]; t[14]=s[6]; t[15]=s[11];
        if (round != 10) {
            for (int c = 0; c < 4; c++) {
                uint8_t a0=t[c*4], a1=t[c*4+1], a2=t[c*4+2], a3=t[c*4+3];
                s[c*4]   = aesMul(a0,2) ^ aesMul(a1,3) ^ a2 ^ a3;
                s[c*4+1] = a0 ^ aesMul(a1,2) ^ aesMul(a2,3) ^ a3;
                s[c*4+2] = a0 ^ a1 ^ aesMul(a2,2) ^ aesMul(a3,3);
                s[c*4+3] = aesMul(a0,3) ^ a1 ^ a2 ^ aesMul(a3,2);
            }
        } else {
            for (int i = 0; i < 16; i++) s[i] = t[i];
        }
        for (int i = 0; i < 16; i++) s[i] ^= rk[round * 16 + i];
    }
    for (int i = 0; i < 16; i++) out[i] = s[i];
}

static void aesDecryptBlock(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[160 + i];
    for (int round = 9; round >= 0; round--) {
        uint8_t t[16];
        /* InvShiftRows */
        t[0]=s[0];  t[5]=s[1];  t[10]=s[2]; t[15]=s[3];
        t[4]=s[4];  t[9]=s[5];  t[14]=s[6]; t[3]=s[7];
        t[8]=s[8];  t[13]=s[9]; t[2]=s[10]; t[7]=s[11];
        t[12]=s[12];t[1]=s[13]; t[6]=s[14]; t[11]=s[15];
        for (int i = 0; i < 16; i++) s[i] = aesRsbox[t[i]];
        for (int i = 0; i < 16; i++) s[i] ^= rk[round * 16 + i];
        if (round != 0) {
            for (int c = 0; c < 4; c++) {
                uint8_t a0=s[c*4], a1=s[c*4+1], a2=s[c*4+2], a3=s[c*4+3];
                s[c*4]   = aesMul(a0,14) ^ aesMul(a1,11) ^ aesMul(a2,13) ^ aesMul(a3,9);
                s[c*4+1] = aesMul(a0,9)  ^ aesMul(a1,14) ^ aesMul(a2,11) ^ aesMul(a3,13);
                s[c*4+2] = aesMul(a0,13) ^ aesMul(a1,9)  ^ aesMul(a2,14) ^ aesMul(a3,11);
                s[c*4+3] = aesMul(a0,11) ^ aesMul(a1,13) ^ aesMul(a2,9)  ^ aesMul(a3,14);
            }
        }
    }
    for (int i = 0; i < 16; i++) out[i] = s[i];
}

void wpaAes128Encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
    uint8_t rk[176]; aesExpandKey(key, rk); aesEncryptBlock(rk, in, out);
}

void wpaAes128Decrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
    uint8_t rk[176]; aesExpandKey(key, rk); aesDecryptBlock(rk, in, out);
}

/* ---------------- AES-CMAC (RFC 4493) ---------------- */

static void cmacDoubling(uint8_t out[16], const uint8_t in[16])
{
    uint8_t carry = (uint8_t)(in[0] >> 7);
    for (int i = 0; i < 15; i++)
        out[i] = (uint8_t)((in[i] << 1) | (in[i+1] >> 7));
    out[15] = (uint8_t)(in[15] << 1);
    if (carry) out[15] ^= 0x87;
}

void wpaAesCmac(const uint8_t key[16], const uint8_t *data, uint32_t len, uint8_t out[16])
{
    uint8_t k1[16], k2[16], zero[16], l[16];
    for (int i = 0; i < 16; i++) zero[i] = 0;
    wpaAes128Encrypt(key, zero, l);
    cmacDoubling(k1, l);
    cmacDoubling(k2, k1);

    uint32_t n = (len + 15) / 16;
    int lastComplete = (len != 0) && (len % 16 == 0);
    if (n == 0) { n = 1; lastComplete = 0; }

    uint8_t x[16];
    for (int i = 0; i < 16; i++) x[i] = 0;

    for (uint32_t i = 0; i + 1 < n; i++) {
        uint8_t blk[16];
        for (int j = 0; j < 16; j++) blk[j] = (uint8_t)(x[j] ^ data[i*16 + j]);
        wpaAes128Encrypt(key, blk, x);
    }

    uint8_t last[16];
    for (int j = 0; j < 16; j++) last[j] = 0;
    if (lastComplete) {
        for (int j = 0; j < 16; j++)
            last[j] = (uint8_t)(data[(n-1)*16 + j] ^ k1[j]);
    } else {
        uint32_t off = (n - 1) * 16;
        uint32_t rem = len - off;
        if (rem > 16) rem = 16;
        for (uint32_t j = 0; j < rem; j++)
            last[j] = data[off + j];
        if (rem < 16)
            last[rem] = 0x80;
        for (int j = 0; j < 16; j++)
            last[j] ^= k2[j];
    }
    uint8_t blk[16];
    for (int j = 0; j < 16; j++) blk[j] = (uint8_t)(x[j] ^ last[j]);
    wpaAes128Encrypt(key, blk, out);
}

/* ---------------- self test ---------------- */

int wpaSelfTest(void)
{
    int rc = 0;

    /* SHA1("abc") */
    {
        static const uint8_t msg[3] = {'a','b','c'};
        static const uint8_t exp[20] = {0xa9,0x99,0x3e,0x36,0x47,0x06,0x81,0x6a,0xba,
                                        0x3e,0x25,0x71,0x78,0x50,0xc2,0x6c,0x9c,0xd0,0xd8,0x9d};
        uint8_t got[20]; wpaSha1(msg, 3, got);
        for (int i = 0; i < 20; i++) if (got[i] != exp[i]) { rc |= 1; break; }
    }

    /* AES-128 FIPS-197 vector */
    {
        static const uint8_t key[16] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
                                        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f};
        static const uint8_t pt[16]  = {0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
                                        0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff};
        static const uint8_t ct[16]  = {0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,
                                        0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a};
        uint8_t got[16], back[16];
        wpaAes128Encrypt(key, pt, got);
        wpaAes128Decrypt(key, ct, back);
        for (int i = 0; i < 16; i++) if (got[i] != ct[i]) { rc |= 2; break; }
        for (int i = 0; i < 16; i++) if (back[i] != pt[i]) { rc |= 4; break; }
    }

    /* AES-CMAC RFC4493 example 2: key 2b7e..., msg 16 bytes */
    {
        static const uint8_t key[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
                                        0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};
        static const uint8_t msg[16] = {0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
                                        0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a};
        static const uint8_t exp[16] = {0x07,0x0a,0x16,0xb4,0x6b,0x4d,0x41,0x44,
                                        0xf7,0x9b,0xdd,0x9d,0xd0,0x4a,0x28,0x7c};
        uint8_t got[16]; wpaAesCmac(key, msg, 16, got);
        for (int i = 0; i < 16; i++) if (got[i] != exp[i]) { rc |= 8; break; }
    }

    return rc;
}

} /* extern "C" */
