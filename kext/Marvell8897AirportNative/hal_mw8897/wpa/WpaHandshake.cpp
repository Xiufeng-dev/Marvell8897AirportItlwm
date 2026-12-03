/*
 * WpaHandshake.cpp - WPA2-PSK handshake helpers (part 1: key derivation).
 *
 *   - PRF-512 / PTK derivation (IEEE 802.11-2012 11.6.1.2)
 *   - AES Key Unwrap (RFC 3394) for EAPOL-Key msg3 key data
 *
 * Self-tested with a Python-generated PRF vector and the RFC 3394 4.1 vector.
 * Kext-safe: no heap, no libc.
 */

#include <IOKit/IOLib.h>
#include <stdint.h>

extern "C" {
void wpaHmacSha1(const uint8_t *key, uint32_t klen,
                 const uint8_t *data, uint32_t dlen, uint8_t out[20]);
void wpaAes128Encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);
void wpaAes128Decrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);
void wpaAesCmac(const uint8_t key[16], const uint8_t *data, uint32_t len, uint8_t out[16]);

/*
 * PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32)  (IEEE 802.11i / RFC 2898)
 * Two 20-byte blocks, truncated to 32 bytes; 8192 HMAC-SHA1 calls once at load.
 */
void wpaDerivePmk(const uint8_t *pass, uint32_t passLen,
                  const uint8_t *ssid, uint32_t ssidLen,
                  uint8_t pmk[32])
{
    uint8_t block[40];
    if (ssidLen > 32)
        ssidLen = 32;
    for (uint32_t b = 1; b <= 2; b++) {
        uint8_t msg[36];
        uint8_t u[20], t[20];
        memcpy(msg, ssid, ssidLen);
        msg[ssidLen + 0] = 0;
        msg[ssidLen + 1] = 0;
        msg[ssidLen + 2] = 0;
        msg[ssidLen + 3] = (uint8_t)b;
        wpaHmacSha1(pass, passLen, msg, ssidLen + 4, u);
        memcpy(t, u, 20);
        for (int i = 1; i < 4096; i++) {
            wpaHmacSha1(pass, passLen, u, 20, u);
            for (int k = 0; k < 20; k++)
                t[k] ^= u[k];
        }
        memcpy(block + (b - 1) * 20, t, 20);
    }
    memcpy(pmk, block, 32);
}

/*
 * PTK = PRF-512(PMK, "Pairwise key expansion",
 *               min(AA,SPA) || max(AA,SPA) || min(ANonce,SNonce) || max(ANonce,SNonce))
 */
void wpaDerivePtk(const uint8_t pmk[32],
                  const uint8_t aa[6], const uint8_t spa[6],
                  const uint8_t anonce[32], const uint8_t snonce[32],
                  uint8_t ptk[64])
{
    uint8_t ctx[76];
    const uint8_t *p1 = aa, *p2 = spa;
    for (int i = 0; i < 6; i++) {
        if (aa[i] != spa[i]) {
            if (aa[i] > spa[i]) { p1 = spa; p2 = aa; }
            break;
        }
    }
    const uint8_t *n1 = anonce, *n2 = snonce;
    for (int i = 0; i < 32; i++) {
        if (anonce[i] != snonce[i]) {
            if (anonce[i] > snonce[i]) { n1 = snonce; n2 = anonce; }
            break;
        }
    }
    for (int i = 0; i < 6; i++) { ctx[i] = p1[i]; ctx[6 + i] = p2[i]; }
    for (int i = 0; i < 32; i++) { ctx[12 + i] = n1[i]; ctx[44 + i] = n2[i]; }

    static const uint8_t label[] = "Pairwise key expansion";
    uint8_t msg[128];
    uint32_t mlen = 0;
    for (uint32_t i = 0; i + 1 < sizeof(label); i++) msg[mlen++] = label[i];  /* no NUL */
    msg[mlen++] = 0x00;
    for (uint32_t i = 0; i < sizeof(ctx); i++) msg[mlen++] = ctx[i];

    uint8_t digest[20];
    uint32_t off = 0;
    for (uint8_t i = 0; off < 64; i++) {
        msg[mlen] = i;
        wpaHmacSha1(pmk, 32, msg, mlen + 1, digest);
        for (uint32_t j = 0; j < 20 && off < 64; j++)
            ptk[off++] = digest[j];
    }
}

/*
 * AES Key Unwrap (RFC 3394).  Returns plaintext length, or -1 on failure.
 * inLen must be a multiple of 8 and >= 24.
 */
int wpaAesUnwrap(const uint8_t kek[16], const uint8_t *in, uint32_t inLen, uint8_t *out)
{
    static const uint8_t iv[8] = {0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6};
    if (inLen < 24 || (inLen % 8) != 0 || inLen > 8 * 65)
        return -1;
    uint32_t n = inLen / 8 - 1;
    uint8_t a[8], r[64][8];
    for (int i = 0; i < 8; i++) a[i] = in[i];
    for (uint32_t i = 0; i < n; i++)
        for (int j = 0; j < 8; j++) r[i][j] = in[8 + i * 8 + j];

    for (int j = 5; j >= 0; j--) {
        for (int i = (int)n; i >= 1; i--) {
            uint64_t t = (uint64_t)n * (uint64_t)j + (uint64_t)i;
            uint8_t blk[16], dec[16];
            for (int k = 0; k < 8; k++) {
                uint8_t tb = (uint8_t)(t >> (56 - 8 * k));
                blk[k] = (uint8_t)(a[k] ^ tb);
            }
            for (int k = 0; k < 8; k++) blk[8 + k] = r[i - 1][k];
            wpaAes128Decrypt(kek, blk, dec);
            for (int k = 0; k < 8; k++) a[k] = dec[k];
            for (int k = 0; k < 8; k++) r[i - 1][k] = dec[8 + k];
        }
    }
    for (int i = 0; i < 8; i++)
        if (a[i] != iv[i])
            return -1;
    for (uint32_t i = 0; i < n; i++)
        for (int j = 0; j < 8; j++) out[i * 8 + j] = r[i][j];
    return (int)(n * 8);
}

/* ---------------- self test ---------------- */

int wpaHandshakeSelfTest(void)
{
    int rc = 0;

    /* PTK vector generated from the same inputs with Python's hmac/hashlib */
    {
        uint8_t pmk[32], aa[6], spa[6], an[32], sn[32], ptk[64];
        for (int i = 0; i < 32; i++) pmk[i] = (uint8_t)i;
        static const uint8_t aav[6]  = {0x00,0x11,0x22,0x33,0x44,0x55};
        static const uint8_t spav[6] = {0x66,0x77,0x88,0x99,0xaa,0xbb};
        for (int i = 0; i < 6; i++) { aa[i] = aav[i]; spa[i] = spav[i]; }
        for (int i = 0; i < 32; i++) { an[i] = (uint8_t)(1 + i); sn[i] = (uint8_t)(0x11 + i); }
        static const uint8_t exp[64] = {
            0x84,0xd1,0x9a,0x9c,0x99,0xe9,0x67,0x57,0x28,0x28,0xeb,0x38,0x64,0xc1,0x2e,0x0d,
            0x54,0xb2,0x4e,0xdf,0x31,0x9b,0x59,0xbe,0xad,0x2b,0x7a,0x4a,0x8f,0x33,0x7e,0xaf,
            0xe7,0x95,0xc7,0x62,0x44,0x68,0x46,0x20,0x3f,0xf2,0xce,0x0b,0xbe,0xf3,0x96,0xae,
            0xaf,0x39,0x6c,0xf2,0x51,0xfb,0xc7,0x56,0x30,0x61,0x0c,0xbd,0x94,0xd9,0xe6,0x43
        };
        wpaDerivePtk(pmk, aa, spa, an, sn, ptk);
        for (int i = 0; i < 64; i++) if (ptk[i] != exp[i]) { rc |= 1; break; }
    }

    /* RFC 3394 4.1: unwrap 1fa68b... -> 00112233445566778899AABBCCDDEEFF */
    {
        static const uint8_t kek[16] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
                                        0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F};
        static const uint8_t wrapped[24] = {
            0x1f,0xa6,0x8b,0x0a,0x81,0x12,0xb4,0x47,0xae,0xf3,0x4b,0xd8,
            0xfb,0x5a,0x7b,0x82,0x9d,0x3e,0x86,0x23,0x71,0xd2,0xcf,0xe5
        };
        static const uint8_t exp[16] = {0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
                                        0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF};
        uint8_t out[32];
        int n = wpaAesUnwrap(kek, wrapped, sizeof(wrapped), out);
        if (n != 16) rc |= 2;
        else for (int i = 0; i < 16; i++) if (out[i] != exp[i]) { rc |= 4; break; }
    }

    return rc;
}

} /* extern "C" */
