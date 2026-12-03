/*
 * WpaSupp.cpp - WPA2-PSK 4-way handshake frame handling (part 2).
 *
 *   buildMsg2:  EAPOL-Key #1 (AP -> STA)  ->  #2 (STA -> AP) with SNonce + MIC
 *   verifyMsg3: EAPOL-Key #3 from AP: MIC check + AES-unwrap of key data (GTK)
 *   buildMsg4:  EAPOL-Key #4 (STA -> AP), MIC + secure, no key data
 *
 * MIC for WPA2-PSK/CCMP is HMAC-SHA1-128 over the EAPOL frame with the MIC
 * field zeroed, keyed with KCK (PTK[0..15]).
 *
 * Self-test builds msg2 from a synthetic msg1 and verifies its own MIC, then
 * verifies that a tampered frame fails.
 */

#include <IOKit/IOLib.h>
#include <stdint.h>

extern "C" {
void wpaHmacSha1(const uint8_t *key, uint32_t klen,
                 const uint8_t *data, uint32_t dlen, uint8_t out[20]);
void wpaDerivePtk(const uint8_t pmk[32],
                  const uint8_t aa[6], const uint8_t spa[6],
                  const uint8_t anonce[32], const uint8_t snonce[32],
                  uint8_t ptk[64]);
int  wpaAesUnwrap(const uint8_t kek[16], const uint8_t *in, uint32_t inLen, uint8_t *out);

/* EAPOL-Key header layout (offsets from start of EAPOL frame) */
#define EAPOL_OFF_VERSION     0
#define EAPOL_OFF_TYPE        1
#define EAPOL_OFF_LENGTH      2
#define EAPOL_OFF_DESC        4
#define EAPOL_OFF_KEYINFO     5
#define EAPOL_OFF_KEYLEN      7
#define EAPOL_OFF_REPLAY      9
#define EAPOL_OFF_NONCE       17
#define EAPOL_OFF_IV          49
#define EAPOL_OFF_RSC         65
#define EAPOL_OFF_KEYID       73
#define EAPOL_OFF_MIC         81
#define EAPOL_OFF_KEYDATALEN  97
#define EAPOL_HDR_LEN         99

#define EAPOL_TYPE_KEY        3
#define EAPOL_DESC_RSN        2

#define KEYINFO_VERSION_MASK  0x0007
#define KEYINFO_PAIRWISE      0x0008
#define KEYINFO_INSTALL       0x0040
#define KEYINFO_ACK           0x0080
#define KEYINFO_MIC           0x0100
#define KEYINFO_SECURE        0x0200
#define KEYINFO_ENCRYPTED     0x1000

static int gBeParse = 0;   /* field order used when reading AP frames */
static int gBeWrite = 0;   /* field order used when building our frames */
void wpaSetEapolBigEndian(int be) { gBeParse = be; gBeWrite = be; }
void wpaSetEapolEndian(int parseBE, int writeBE) { gBeParse = parseBE; gBeWrite = writeBE; }
static uint16_t get16(const uint8_t *p)
{
    return gBeParse ? (uint16_t)((p[0] << 8) | p[1])
                    : (uint16_t)(p[0] | (p[1] << 8));
}
static void put16(uint8_t *p, uint16_t v)
{
    if (gBeWrite) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
    else          { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
}

static bool eapolKeyValid(const uint8_t *f, uint32_t len)
{
    if (len < EAPOL_HDR_LEN)
        return false;
    if (f[EAPOL_OFF_TYPE] != EAPOL_TYPE_KEY || f[EAPOL_OFF_DESC] != EAPOL_DESC_RSN)
        return false;
    uint16_t bodyLen = get16(f + EAPOL_OFF_LENGTH);
    if ((uint32_t)bodyLen + 4 != len)
        return false;
    uint16_t kdLen = get16(f + EAPOL_OFF_KEYDATALEN);
    if ((uint32_t)EAPOL_HDR_LEN + kdLen > len)
        return false;
    return true;
}

static void eapolMic(const uint8_t kck[16], const uint8_t *frame, uint32_t len, uint8_t mic[16])
{
    uint8_t tmp[512];
    if (len > sizeof(tmp)) len = sizeof(tmp);
    for (uint32_t i = 0; i < len; i++) tmp[i] = frame[i];
    for (int i = 0; i < 16; i++) tmp[EAPOL_OFF_MIC + i] = 0;
    uint8_t digest[20];
    wpaHmacSha1(kck, 16, tmp, len, digest);
    for (int i = 0; i < 16; i++) mic[i] = digest[i];
}

/*
 * Build EAPOL-Key msg2.
 *   msg1/msg1Len : the AP's first EAPOL-Key frame
 *   rsnIe/rsnLen : RSN IE to echo in key data (may be NULL/0)
 *   out          : buffer (>= sizeof(msg1) + rsnLen, and <= 512)
 * Returns frame length, or -1.
 */
int wpaBuildMsg2(const uint8_t *msg1, uint32_t msg1Len,
                 const uint8_t *rsnIe, uint32_t rsnLen,
                 const uint8_t pmk[32],
                 const uint8_t sta[6], const uint8_t ap[6],
                 uint8_t snonce[32], uint8_t ptk[64],
                 uint8_t *out, uint32_t outCap)
{
    if (!eapolKeyValid(msg1, msg1Len))
        return -1;
    uint16_t kdLen = get16(msg1 + EAPOL_OFF_KEYDATALEN);
    if ((uint32_t)EAPOL_HDR_LEN + kdLen > msg1Len)
        return -1;
    if ((uint32_t)EAPOL_HDR_LEN + rsnLen > outCap)
        return -1;

    uint16_t keyInfo = get16(msg1 + EAPOL_OFF_KEYINFO);
    if (!(keyInfo & KEYINFO_ACK) || !(keyInfo & KEYINFO_PAIRWISE))
        return -1;

    const uint8_t *anonce = msg1 + EAPOL_OFF_NONCE;
    wpaDerivePtk(pmk, ap, sta, anonce, snonce, ptk);

    uint32_t len = EAPOL_HDR_LEN + rsnLen;
    for (uint32_t i = 0; i < len; i++) out[i] = 0;
    out[EAPOL_OFF_VERSION] = msg1[EAPOL_OFF_VERSION];
    out[EAPOL_OFF_TYPE] = EAPOL_TYPE_KEY;
    put16(out + EAPOL_OFF_LENGTH, (uint16_t)(len - 4));
    out[EAPOL_OFF_DESC] = EAPOL_DESC_RSN;
    memcpy(out + EAPOL_OFF_NONCE, snonce, 32);
    uint16_t ki = (uint16_t)(keyInfo & KEYINFO_VERSION_MASK);
    ki |= KEYINFO_PAIRWISE | KEYINFO_MIC;
    put16(out + EAPOL_OFF_KEYINFO, ki);
    put16(out + EAPOL_OFF_KEYLEN, 0);   /* msg2 carries no key */
    for (int i = 0; i < 8; i++) out[EAPOL_OFF_REPLAY + i] = msg1[EAPOL_OFF_REPLAY + i];
    for (int i = 0; i < 32; i++) out[EAPOL_OFF_NONCE + i] = snonce[i];
    put16(out + EAPOL_OFF_KEYDATALEN, (uint16_t)rsnLen);
    if (rsnIe && rsnLen)
        for (uint32_t i = 0; i < rsnLen; i++) out[EAPOL_HDR_LEN + i] = rsnIe[i];

    uint8_t mic[16];
    eapolMic(ptk, out, len, mic);
    for (int i = 0; i < 16; i++) out[EAPOL_OFF_MIC + i] = mic[i];
    return (int)len;
}

/*
 * Verify EAPOL-Key msg3 (MIC + unwrap key data).
 * On success fills gtk/gtkLen (may be 0) and returns 0.
 */
int wpaVerifyMsg3(const uint8_t *msg3, uint32_t msg3Len, const uint8_t ptk[64],
                  uint8_t *gtk, uint32_t *gtkLen)
{
    if (!eapolKeyValid(msg3, msg3Len))
        return -1;
    uint16_t keyInfo = get16(msg3 + EAPOL_OFF_KEYINFO);
    if (!(keyInfo & KEYINFO_MIC))
        return -2;

    uint8_t mic[16];
    eapolMic(ptk, msg3, msg3Len, mic);
    for (int i = 0; i < 16; i++)
        if (mic[i] != msg3[EAPOL_OFF_MIC + i])
            return -3;

    *gtkLen = 0;
    uint16_t kdLen = get16(msg3 + EAPOL_OFF_KEYDATALEN);
    if (!kdLen)
        return 0;
    if ((uint32_t)EAPOL_HDR_LEN + kdLen > msg3Len)
        return -4;
    if (!(keyInfo & KEYINFO_ENCRYPTED))
        return -5;

    const uint8_t *kd = msg3 + EAPOL_HDR_LEN;
    if (kdLen > 120)
        return -6;
    uint8_t plain[128];
    int n = wpaAesUnwrap(ptk + 16, kd, kdLen, plain);
    if (n < 0)
        return -6;

    /* Walk KDEs looking for the GTK (OUI 00:0f:ac, type 1 = GTK). */
    int off = 0;
    while (off + 6 <= n) {
        uint8_t id = plain[off];
        uint8_t l = plain[off + 1];
        if (id == 0xdd && l >= 6 && off + 2 + l <= n) {
            const uint8_t *p = plain + off + 2;
            if (p[0] == 0x00 && p[1] == 0x0f && p[2] == 0xac && p[3] == 0x01) {
                uint32_t gl = (uint32_t)l - 6;
                if (gl > 32) gl = 32;
                for (uint32_t i = 0; i < gl; i++) gtk[i] = p[6 + i];
                *gtkLen = gl;
                return 0;
            }
        }
        off += 2 + l;
    }
    return 0;
}

/*
 * Build EAPOL-Key msg4 (response to msg3).  Returns length or -1.
 */
int wpaBuildMsg4(const uint8_t *msg3, uint32_t msg3Len, const uint8_t ptk[64],
                 const uint8_t snonce[32], uint8_t *out, uint32_t outCap)
{
    if (!eapolKeyValid(msg3, msg3Len) || outCap < EAPOL_HDR_LEN)
        return -1;
    uint16_t keyInfo = get16(msg3 + EAPOL_OFF_KEYINFO);
    uint32_t len = EAPOL_HDR_LEN;
    for (uint32_t i = 0; i < len; i++) out[i] = msg3[i];
    memcpy(out + EAPOL_OFF_NONCE, snonce, 32);
    put16(out + EAPOL_OFF_KEYLEN, 0);   /* RSN msg4: key length must be 0 */
    uint16_t ki = (uint16_t)(keyInfo & KEYINFO_VERSION_MASK);
    ki |= KEYINFO_PAIRWISE | KEYINFO_MIC | KEYINFO_SECURE;
    put16(out + EAPOL_OFF_KEYINFO, ki);
    put16(out + EAPOL_OFF_KEYDATALEN, 0);
    for (int i = 0; i < 16; i++) out[EAPOL_OFF_MIC + i] = 0;
    put16(out + EAPOL_OFF_LENGTH, (uint16_t)(len - 4));
    uint8_t mic[16];
    eapolMic(ptk, out, len, mic);
    for (int i = 0; i < 16; i++) out[EAPOL_OFF_MIC + i] = mic[i];
    return (int)len;
}

/*
 * Group key handshake (GTK rekey). 2026-11-11.
 *
 * A GTK rekey arrives as an EAPOL-Key with Key Type = 0 (group), ACK set and
 * MIC clear - i.e. exactly the shape the pairwise "msg1" test matches. That is
 * how this driver used to answer it: it read a bogus ANonce out of the key-data
 * area, derived a fresh PTK from it, and sent a msg2 whose MIC the AP could not
 * accept. The AP retried, gave up, and the station kept the old GTK while the
 * AP had already switched to the new one: every broadcast/multicast frame
 * (ARP, DHCP, mDNS) stops arriving while unicast keeps working. It never showed
 * up in a capture because no tested hotspot rekeyed inside a session.
 *
 * The group handshake is two messages: the AP's msg1 carries the new GTK
 * wrapped with the KEK, the station answers with a msg2 that carries only a
 * MIC, and then installs the GTK under the index the AP named.
 */
int wpaParseGroupMsg1(const uint8_t *msg1, uint32_t msg1Len, const uint8_t ptk[64],
                      uint8_t *gtk, uint32_t *gtkLen, uint8_t *keyIdx)
{
    if (!eapolKeyValid(msg1, msg1Len))
        return -1;
    const uint16_t keyInfo = get16(msg1 + EAPOL_OFF_KEYINFO);
    if (keyInfo & KEYINFO_PAIRWISE)
        return -2;                       /* pairwise frame: not this path */
    if (!(keyInfo & KEYINFO_ACK) || (keyInfo & KEYINFO_MIC))
        return -3;                       /* not a group msg1 */
    *keyIdx = (uint8_t)((keyInfo >> 4) & 0x3);
    *gtkLen = 0;
    const uint16_t kdLen = get16(msg1 + EAPOL_OFF_KEYDATALEN);
    if (!kdLen || !(keyInfo & KEYINFO_ENCRYPTED))
        return -4;
    if ((uint32_t)EAPOL_HDR_LEN + kdLen > msg1Len || kdLen > 120)
        return -5;
    uint8_t plain[128];
    const int n = wpaAesUnwrap(ptk + 16, msg1 + EAPOL_HDR_LEN, kdLen, plain);
    if (n < 0)
        return -6;

    /* Walk KDEs looking for the GTK (OUI 00:0f:ac, type 1 = GTK). */
    int off = 0;
    while (off + 6 <= n) {
        const uint8_t id = plain[off];
        const uint8_t l = plain[off + 1];
        if (id == 0xdd && l >= 6 && off + 2 + l <= n) {
            const uint8_t *p = plain + off + 2;
            if (p[0] == 0x00 && p[1] == 0x0f && p[2] == 0xac && p[3] == 0x01) {
                uint32_t gl = (uint32_t)l - 6;
                if (gl > 32) gl = 32;
                for (uint32_t i = 0; i < gl; i++) gtk[i] = p[6 + i];
                /* The KDE's key-info byte names the index (bits 4..5). */
                *keyIdx = (uint8_t)((p[5] >> 4) & 0x3);
                *gtkLen = gl;
                return 0;
            }
        }
        off += 2 + l;
    }
    return -7;
}

/*
 * Build the station's group msg2: same replay counter, no nonce, no key data,
 * MIC keyed with the KCK (PTK[0..15]) and Key Type = 0 (group).
 */
int wpaBuildGroupMsg2(const uint8_t *msg1, uint32_t msg1Len, const uint8_t ptk[64],
                      uint8_t *out, uint32_t outCap)
{
    if (!eapolKeyValid(msg1, msg1Len) || outCap < EAPOL_HDR_LEN)
        return -1;
    const uint32_t len = EAPOL_HDR_LEN;
    for (uint32_t i = 0; i < len; i++) out[i] = msg1[i];
    memset(out + EAPOL_OFF_NONCE, 0, 32);
    memset(out + EAPOL_OFF_IV, 0, 16);
    memset(out + EAPOL_OFF_RSC, 0, 8);
    memset(out + EAPOL_OFF_KEYID, 0, 8);
    put16(out + EAPOL_OFF_KEYLEN, 0);
    const uint16_t ki = (uint16_t)((get16(msg1 + EAPOL_OFF_KEYINFO) &
                                    KEYINFO_VERSION_MASK) |
                                   KEYINFO_MIC | KEYINFO_SECURE);
    put16(out + EAPOL_OFF_KEYINFO, ki);
    put16(out + EAPOL_OFF_KEYDATALEN, 0);
    memset(out + EAPOL_OFF_MIC, 0, 16);
    put16(out + EAPOL_OFF_LENGTH, (uint16_t)(len - 4));
    uint8_t mic[16];
    eapolMic(ptk, out, len, mic);
    memcpy(out + EAPOL_OFF_MIC, mic, 16);
    return (int)len;
}

/* ---------------- self test ---------------- */

int wpaSuppSelfTest(void)
{
    int rc = 0;

    uint8_t pmk[32];
    for (int i = 0; i < 32; i++) pmk[i] = (uint8_t)(0x40 + i);
    static const uint8_t ap[6]  = {0x02,0x11,0x22,0x33,0x44,0x55};
    static const uint8_t sta[6] = {0xbc,0x83,0x85,0x11,0x11,0xf6};

    /* synthetic msg1: 99-byte header, ACK+pairwise, ANonce = 0x80..0x9f */
    uint8_t msg1[99];
    for (int i = 0; i < 99; i++) msg1[i] = 0;
    msg1[EAPOL_OFF_VERSION] = 2;
    msg1[EAPOL_OFF_TYPE] = EAPOL_TYPE_KEY;
    put16(msg1 + EAPOL_OFF_LENGTH, 95);
    msg1[EAPOL_OFF_DESC] = EAPOL_DESC_RSN;
    put16(msg1 + EAPOL_OFF_KEYINFO, (uint16_t)(2 | KEYINFO_PAIRWISE | KEYINFO_ACK));
    put16(msg1 + EAPOL_OFF_KEYLEN, 16);
    for (int i = 0; i < 32; i++) msg1[EAPOL_OFF_NONCE + i] = (uint8_t)(0x80 + i);

    uint8_t snonce[32], ptk[64], out[256];
    for (int i = 0; i < 32; i++) snonce[i] = (uint8_t)(0x20 + i);

    int n = wpaBuildMsg2(msg1, sizeof(msg1), nullptr, 0, pmk, sta, ap,
                         snonce, ptk, out, sizeof(out));
    if (n != EAPOL_HDR_LEN) {
        rc |= 1;
    } else {
        if (!eapolKeyValid(out, (uint32_t)n)) rc |= 2;
        if (!(get16(out + EAPOL_OFF_KEYINFO) & KEYINFO_MIC)) rc |= 4;
        if (get16(out + EAPOL_OFF_KEYINFO) & KEYINFO_ACK) rc |= 8;
        /* our own MIC must verify */
        uint8_t mic[16];
        eapolMic(ptk, out, (uint32_t)n, mic);
        for (int i = 0; i < 16; i++) if (mic[i] != out[EAPOL_OFF_MIC + i]) { rc |= 16; break; }
        /* tampering must break it */
        out[EAPOL_OFF_REPLAY] ^= 0xff;
        eapolMic(ptk, out, (uint32_t)n, mic);
        if (mic[0] == out[EAPOL_OFF_MIC]) rc |= 32;
        out[EAPOL_OFF_REPLAY] ^= 0xff;
    }

    /* msg3 with no key data: MIC valid -> verify OK */
    {
        uint8_t msg3[EAPOL_HDR_LEN];
        for (int i = 0; i < EAPOL_HDR_LEN; i++) msg3[i] = out[i];
        put16(msg3 + EAPOL_OFF_KEYINFO, (uint16_t)(2 | KEYINFO_PAIRWISE | KEYINFO_MIC | KEYINFO_SECURE));
        put16(msg3 + EAPOL_OFF_KEYDATALEN, 0);
        put16(msg3 + EAPOL_OFF_LENGTH, EAPOL_HDR_LEN - 4);
        uint8_t mic[16];
        eapolMic(ptk, msg3, EAPOL_HDR_LEN, mic);
        for (int i = 0; i < 16; i++) msg3[EAPOL_OFF_MIC + i] = mic[i];
        uint8_t gtk[32]; uint32_t gl = 0;
        if (wpaVerifyMsg3(msg3, EAPOL_HDR_LEN, ptk, gtk, &gl) != 0) rc |= 64;
        uint8_t msg4[128];
        if (wpaBuildMsg4(msg3, EAPOL_HDR_LEN, ptk, snonce, msg4, sizeof(msg4)) != EAPOL_HDR_LEN) rc |= 128;
    }

    return rc;
}

} /* extern "C" */
