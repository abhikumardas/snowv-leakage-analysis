/*
 * ============================================================================
 * SNOW-V Persistent S-Box Fault: Partial Internal State Recovery Verification
 * ============================================================================
 *
 * Cryptanalytic Verification Scope:
 *   Evaluates empirical partial internal-state recovery across N_keys = 1,000
 *   random 256-bit keys under the baseline single-entry persistent S-box
 *   fault SBox_faulty[0x01] = 0x63 (replacing 0x7C, output difference 0x1F)
 *   injected at AES state byte lane (0,0):
 *
 *   1. Clean Initialization Survival:
 *      Measures the fraction of random (K, IV) pairs completing the 16-step
 *      warm-up phase without activating the corrupted entry (~89.6%).
 *   2. Exact First-Hit State-Byte Recovery (Zero Timing Oracle):
 *      - Signature A (R2-first hit): Detects the deterministic MixColumns
 *        output (0x211F1F3E, 0, 0, 0) in dZ^(t0+1), pinning t0 without
 *        external clock synchronization and recovering R1^(t0)[0] = 0x01.
 *      - Signature B (R3-first hit): Detects the 24-bit carry-mask signature
 *        in dZ^(t0+2) and recovers R2^(t0)[0] = 0x01.
 *   3. Modular-Addition Carry & Byte-0 Candidate Filtering at t0 + 2:
 *      - Recovers exact low-order bits of the internal 24-bit modular sum
 *        U_i = ((T1_i >> 8) + (R1_i >> 8)) mod 2^24 from carry propagation.
 *      - Filters the 256 hypotheses for R2^(t0+1)[0] byte 0 using observed
 *        byte-0 differential transitions in dZ^(t0+2)[0].
 *
 * Output Artifact:
 *   state_recovery_verification.csv : Per-key detection cycle, recovery
 *                                     verification flags, and candidate counts.
 * ============================================================================
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <inttypes.h>
#include <math.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;

/* ------------------ Experiment & Verification Configuration ---------------- */
#define NUM_KEYS   1000       /* Ensemble size of random 256-bit keys          */
#define MAX_BLOCKS 2048       /* Maximum running-phase observation window      */

/* Exact MixColumns image of (0x7C ^ 0x63 = 0x1F) at AES state byte (0,0) */
#define R2_SIG_WORD0 0x211F1F3EUL

/* Standard Rijndael AES S-Box (256 bytes, 16x16 row-major layout) */
static const u8 SBox[256] =
{
    0x63,0x7C,0x77,0x7B,0xF2,0x6B,0x6F,0xC5,0x30,0x01,0x67,0x2B,0xFE,0xD7,0xAB,0x76,
    0xCA,0x82,0xC9,0x7D,0xFA,0x59,0x47,0xF0,0xAD,0xD4,0xA2,0xAF,0x9C,0xA4,0x72,0xC0,
    0xB7,0xFD,0x93,0x26,0x36,0x3F,0xF7,0xCC,0x34,0xA5,0xE5,0xF1,0x71,0xD8,0x31,0x15,
    0x04,0xC7,0x23,0xC3,0x18,0x96,0x05,0x9A,0x07,0x12,0x80,0xE2,0xEB,0x27,0xB2,0x75,
    0x09,0x83,0x2C,0x1A,0x1B,0x6E,0x5A,0xA0,0x52,0x3B,0xD6,0xB3,0x29,0xE3,0x2F,0x84,
    0x53,0xD1,0x00,0xED,0x20,0xFC,0xB1,0x5B,0x6A,0xCB,0xBE,0x39,0x4A,0x4C,0x58,0xCF,
    0xD0,0xEF,0xAA,0xFB,0x43,0x4D,0x33,0x85,0x45,0xF9,0x02,0x7F,0x50,0x3C,0x9F,0xA8,
    0x51,0xA3,0x40,0x8F,0x92,0x9D,0x38,0xF5,0xBC,0xB6,0xDA,0x21,0x10,0xFF,0xF3,0xD2,
    0xCD,0x0C,0x13,0xEC,0x5F,0x97,0x44,0x17,0xC4,0xA7,0x7E,0x3D,0x64,0x5D,0x19,0x73,
    0x60,0x81,0x4F,0xDC,0x22,0x2A,0x90,0x88,0x46,0xEE,0xB8,0x14,0xDE,0x5E,0x0B,0xDB,
    0xE0,0x32,0x3A,0x0A,0x49,0x06,0x24,0x5C,0xC2,0xD3,0xAC,0x62,0x91,0x95,0xE4,0x79,
    0xE7,0xC8,0x37,0x6D,0x8D,0xD5,0x4E,0xA9,0x6C,0x56,0xF4,0xEA,0x65,0x7A,0xAE,0x08,
    0xBA,0x78,0x25,0x2E,0x1C,0xA6,0xB4,0xC6,0xE8,0xDD,0x74,0x1F,0x4B,0xBD,0x8B,0x8A,
    0x70,0x3E,0xB5,0x66,0x48,0x03,0xF6,0x0E,0x61,0x35,0x57,0xB9,0x86,0xC1,0x1D,0x9E,
    0xE1,0xF8,0x98,0x11,0x69,0xD9,0x8E,0x94,0x9B,0x1E,0x87,0xE9,0xCE,0x55,0x28,0xDF,
    0x8C,0xA1,0x89,0x0D,0xBF,0xE6,0x42,0x68,0x41,0x99,0x2D,0x0F,0xB0,0x54,0xBB,0x16
};

static u8 SBox_faulty[256];
static const u8 Sigma[16]   = {0,4,8,12,1,5,9,13,2,6,10,14,3,7,11,15};
static const u32 AesKey1[4] = {0,0,0,0};
static const u32 AesKey2[4] = {0,0,0,0};

#define MAKEU32(a,b) (((u32)(a) << 16) | ((u32)(b)))
#define MAKEU16(a,b) (((u16)(a) << 8)  | ((u16)(b)))

/* Finite field reduction polynomials over F_{2^16} */
#define A_POLY      0x990Fu
#define A_POLY_INV  0xCC87u
#define B_POLY      0xC963u
#define B_POLY_INV  0xE4B1u

/* Encapsulated SNOW-V cipher instance for side-by-side clean/faulty runs */
typedef struct {
    u16 A[16], B[16];         /* Coupled 256-bit LFSRs (16 x 16-bit cells) */
    u32 R1[4], R2[4], R3[4];  /* Three 128-bit FSM registers (4 x 32-bit)  */
    int fault_active;         /* 0 = fault-free, 1 = SBox_faulty enabled   */
    uint64_t fault_hits;      /* Cumulative effective fault activations    */
} snowv_ctx;

/* Deterministic xorshift64* PRNG for reproducible key generation */
static uint64_t rng_state = 0x20261207CAFEBABEULL;
static uint64_t rng_next(void)
{
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static inline u16 mul_x(u16 v, u16 poly)
{
    return (v & 0x8000u) ? (u16)((v << 1) ^ poly) : (u16)(v << 1);
}

static inline u16 mul_x_inv(u16 v, u16 poly_inv)
{
    return (v & 0x0001u) ? (u16)((v >> 1) ^ poly_inv) : (u16)(v >> 1);
}

/* 16-byte matrix transpose permutation Sigma */
static void permute_sigma(u32 *state)
{
    u8 tmp[16];
    for (int i = 0; i < 16; i++)
        tmp[i] = (u8)(state[Sigma[i] >> 2] >> ((Sigma[i] & 3) << 3));
    for (int i = 0; i < 4; i++)
        state[i] = MAKEU32(MAKEU16(tmp[4*i+3], tmp[4*i+2]), MAKEU16(tmp[4*i+1], tmp[4*i]));
}

/* Single AES encryption round used in FSM updates (fault restricted to (0,0)) */
static void aes_enc_round(snowv_ctx *c, u32 *result, const u32 *state, const u32 *roundKey)
{
    #define ROTL32(word32, offset) (((word32) << (offset)) | ((word32) >> (32 - (offset))))
    #define SB(index, offset) (((u32)(sb[(index) % 16])) << ((offset) * 8))

    u8 sb[16];
    for (int i = 0; i < 4; i++)
    {
        for (int j = 0; j < 4; j++)
        {
            u8 x = (u8)((state[i] >> (j * 8)) & 0xffu);
            u8 y_correct = SBox[x];
            u8 y_faulty  = SBox_faulty[x];

            if (c->fault_active && i == 0 && j == 0)
            {
                sb[i * 4 + j] = y_faulty;
                if (y_faulty != y_correct) c->fault_hits++;
            }
            else
            {
                sb[i * 4 + j] = y_correct;
            }
        }
    }

    for (int j = 0; j < 4; j++)
    {
        u32 w = SB(j*4 + 0, 3) | SB(j*4 + 5, 0) | SB(j*4 + 10, 1) | SB(j*4 + 15, 2);
        u32 t = ROTL32(w, 16) ^ ((w << 1) & 0xfefefefeUL) ^ (((w >> 7) & 0x01010101UL) * 0x1b);
        result[j] = roundKey[j] ^ w ^ t ^ ROTL32(t, 8);
    }

    #undef SB
    #undef ROTL32
}

/* FSM state transition */
static void fsm_update(snowv_ctx *c)
{
    u32 R1temp[4];
    memcpy(R1temp, c->R1, sizeof(R1temp));

    for (int i = 0; i < 4; i++)
    {
        u32 T2 = MAKEU32(c->A[2*i+1], c->A[2*i]);
        c->R1[i] = (T2 ^ c->R3[i]) + c->R2[i];
    }
    permute_sigma(c->R1);

    aes_enc_round(c, c->R3, c->R2, AesKey2);
    aes_enc_round(c, c->R2, R1temp, AesKey1);
}

/* Coupled LFSR update (8 internal 16-bit shifts per block) */
static void lfsr_update(snowv_ctx *c)
{
    for (int i = 0; i < 8; i++)
    {
        u16 u = mul_x(c->A[0], A_POLY) ^ c->A[1] ^ mul_x_inv(c->A[8], A_POLY_INV) ^ c->B[0];
        u16 v = mul_x(c->B[0], B_POLY) ^ c->B[3] ^ mul_x_inv(c->B[8], B_POLY_INV) ^ c->A[0];
        for (int j = 0; j < 15; j++)
        {
            c->A[j] = c->A[j + 1];
            c->B[j] = c->B[j + 1];
        }
        c->A[15] = u;
        c->B[15] = v;
    }
}

/* Generate 128-bit keystream word block and record optional T1 tap words */
static void keystream_words(snowv_ctx *c, u32 z_words[4], u32 t1_words[4])
{
    for (int i = 0; i < 4; i++)
    {
        u32 T1 = MAKEU32(c->B[2*i+9], c->B[2*i+8]);
        if (t1_words) t1_words[i] = T1;
        z_words[i] = (T1 + c->R1[i]) ^ c->R2[i];
    }
    fsm_update(c);
    lfsr_update(c);
}

/* Key and IV initialization (16 warm-up rounds) */
static void keyiv_setup(snowv_ctx *c, const u8 key[32], const u8 iv[16], int fault_active)
{
    c->fault_active = fault_active;
    c->fault_hits = 0;

    for (int i = 0; i < 8; i++)
    {
        c->A[i]   = MAKEU16(iv[2*i+1], iv[2*i]);
        c->A[i+8] = MAKEU16(key[2*i+1], key[2*i]);
        c->B[i]   = 0x0000u;
        c->B[i+8] = MAKEU16(key[2*i+17], key[2*i+16]);
    }
    for (int i = 0; i < 4; i++)
        c->R1[i] = c->R2[i] = c->R3[i] = 0x00000000u;

    for (int r = 0; r < 16; r++)
    {
        u32 zw[4];
        keystream_words(c, zw, NULL);
        for (int j = 0; j < 4; j++)
        {
            c->A[2*j + 8] ^= (u16)(zw[j] & 0xffffu);
            c->A[2*j + 9] ^= (u16)((zw[j] >> 16) & 0xffffu);
        }
        if (r == 14)
        {
            for (int j = 0; j < 4; j++)
                c->R1[j] ^= MAKEU32(MAKEU16(key[4*j+3], key[4*j+2]), MAKEU16(key[4*j+1], key[4*j+0]));
        }
        if (r == 15)
        {
            for (int j = 0; j < 4; j++)
                c->R1[j] ^= MAKEU32(MAKEU16(key[4*j+19], key[4*j+18]), MAKEU16(key[4*j+17], key[4*j+16]));
        }
    }
}

/* Check if upper 24-bit difference is 0 or a contiguous low-bit carry mask (2^k - 1) */
static int is_carry_mask24(u32 u24)
{
    return ((u24 + 1u) & u24) == 0u;
}

/* Count set bits in a 24-bit carry mask */
static int popcount24(u32 x)
{
    int c = 0;
    while (x) { c += (int)(x & 1u); x >>= 1; }
    return c;
}

/* Filter candidates for R2^(t0+1)[0] byte 0 using observed byte-0 differential */
static int filter_r2_byte0(u8 obs_dz_b0, u8 true_r2_b0, int *true_survived)
{
    int survivors = 0;
    *true_survived = 0;
    for (int cand = 0; cand < 256; cand++)
    {
        u8 delta_mod = (u8)(((cand ^ 0x3E) - cand) & 0xFF);
        int ok = 0;
        for (int u = 0; u < 256; u++)
        {
            u8 pred = (u8)(u ^ ((u + delta_mod) & 0xFF));
            if (pred == obs_dz_b0)
            {
                ok = 1;
                break;
            }
        }
        if (ok)
        {
            survivors++;
            if (cand == true_r2_b0) *true_survived = 1;
        }
    }
    return survivors;
}

int main(void)
{
    memcpy(SBox_faulty, SBox, sizeof(SBox));
    SBox_faulty[0x01] = 0x63; /* Persistent fault: S'(0x01) = 0x63 (orig 0x7C) */

    u8 iv[16] = {0};

    int clean_init_keys = 0;
    int detected_total = 0;
    int detected_r2 = 0, correct_r2 = 0;
    int detected_r3 = 0, correct_r3 = 0;
    int detected_ambig = 0;

    /* Empirical hit-rate milestones among clean-init keys */
    const int milestones[5] = {128, 256, 512, 1024, 2048};
    int hits_by_milestone[5] = {0, 0, 0, 0, 0};

    /* Step 2: Carry-propagation & byte-0 filtering metrics */
    int carry_eval_cases = 0;
    uint64_t carry_bits_total = 0;
    uint64_t carry_bits_correct = 0;

    int r2_b0_eval_cases = 0;
    int r2_b0_true_survived_cnt = 0;
    uint64_t r2_b0_survivors_sum = 0;

    FILE *csv = fopen("state_recovery_verification.csv", "w");
    if (csv)
    {
        fprintf(csv, "key_id,init_clean,hit_type,t_detect,recovered_byte_ok,carry_bits_rec,carry_bits_ok,r2_b0_survivors,r2_b0_true_ok\n");
    }

    for (int k = 0; k < NUM_KEYS; k++)
    {
        u8 key[32];
        for (int b = 0; b < 32; b++) key[b] = (u8)(rng_next() & 0xffu);

        snowv_ctx clean, faulty;
        keyiv_setup(&clean, key, iv, 0);
        keyiv_setup(&faulty, key, iv, 1);

        if (faulty.fault_hits > 0)
        {
            if (csv) fprintf(csv, "%d,0,INIT_HIT,-1,0,0,0,0,0\n", k);
            continue;
        }
        clean_init_keys++;

        /* Rolling history of true clean internal bytes from t-2 and t-1 */
        u8 hist_r1_b0[2] = {0, 0};
        u8 hist_r2_b0[2] = {0, 0};

        int found = 0;
        for (int t = 0; t < MAX_BLOCKS; t++)
        {
            u8 cur_r1_b0 = (u8)(clean.R1[0] & 0xffu);
            u8 cur_r2_b0 = (u8)(clean.R2[0] & 0xffu);
            u32 cur_r1[4], cur_t1[4], zc[4], zf[4], dz[4];
            memcpy(cur_r1, clean.R1, sizeof(cur_r1));

            keystream_words(&clean, zc, cur_t1);
            keystream_words(&faulty, zf, NULL);

            int nonzero = 0;
            for (int i = 0; i < 4; i++)
            {
                dz[i] = zc[i] ^ zf[i];
                if (dz[i] != 0u) nonzero = 1;
            }

            if (nonzero)
            {
                found = 1;
                detected_total++;
                for (int m = 0; m < 5; m++)
                {
                    if (t < milestones[m]) hits_by_milestone[m]++;
                }

                /* Signature A: Exact MixColumns output from R2-first hit at t-1 */
                if (dz[0] == R2_SIG_WORD0 && dz[1] == 0u && dz[2] == 0u && dz[3] == 0u)
                {
                    detected_r2++;
                    int byte_ok = (t >= 1 && hist_r1_b0[0] == 0x01u) ? 1 : 0;
                    if (byte_ok) correct_r2++;

                    /* Advance 1 step to t0 + 2 (= t + 1) to evaluate carry propagation & R2_b0 filtering */
                    int c_bits = 0, c_ok = 0, surv = 256, true_ok = 0;
                    if (t + 1 < MAX_BLOCKS)
                    {
                        u32 r1_next[4], t1_next[4], zc_n[4], zf_n[4], dz_n[4];
                        memcpy(r1_next, clean.R1, sizeof(r1_next));

                        keystream_words(&clean, zc_n, t1_next);
                        keystream_words(&faulty, zf_n, NULL);

                        int clean_carry_step = (faulty.fault_hits == 1) ? 1 : 0;
                        for (int i = 0; i < 4; i++)
                        {
                            dz_n[i] = zc_n[i] ^ zf_n[i];
                            if (!is_carry_mask24(dz_n[i] >> 8)) clean_carry_step = 0;
                        }
                        if (clean_carry_step && (dz_n[0] & 1u) == 0u)
                        {
                            carry_eval_cases++;
                            for (int i = 0; i < 4; i++)
                            {
                                u32 u24 = dz_n[i] >> 8;
                                if (u24 != 0u)
                                {
                                    int bits = popcount24(u24);
                                    u32 true_U = ((t1_next[i] >> 8) + (r1_next[i] >> 8)) & 0xFFFFFFu;
                                    u32 pred_low = (bits == 24) ? 0xFFFFFFu : ((1u << (bits - 1)) - 1u);
                                    u32 mask = (bits == 24) ? 0xFFFFFFu : ((1u << bits) - 1u);
                                    c_bits += bits;
                                    if ((true_U & mask) == pred_low) c_ok += bits;
                                }
                            }
                            carry_bits_total += (uint64_t)c_bits;
                            carry_bits_correct += (uint64_t)c_ok;

                            /* Filter R2^(t0+1)[0] byte 0 (= cur_r2_b0 saved at step t) */
                            r2_b0_eval_cases++;
                            surv = filter_r2_byte0((u8)(dz_n[0] & 0xFFu), cur_r2_b0, &true_ok);
                            r2_b0_survivors_sum += (uint64_t)surv;
                            if (true_ok) r2_b0_true_survived_cnt++;
                        }
                    }
                    if (csv) fprintf(csv, "%d,1,R2_FIRST,%d,%d,%d,%d,%d,%d\n",
                                     k, t, byte_ok, c_bits, c_ok, surv, true_ok);
                }
                /* Signature B: R3-first hit at t-2 (carry mask across all 4 words) */
                else if (is_carry_mask24(dz[0] >> 8) && is_carry_mask24(dz[1] >> 8) &&
                         is_carry_mask24(dz[2] >> 8) && is_carry_mask24(dz[3] >> 8) &&
                         (dz[0] & 1u) == 0u)
                {
                    detected_r3++;
                    int byte_ok = (t >= 2 && hist_r2_b0[1] == 0x01u) ? 1 : 0;
                    if (byte_ok) correct_r3++;

                    int c_bits = 0, c_ok = 0;
                    carry_eval_cases++;
                    for (int i = 0; i < 4; i++)
                    {
                        u32 u24 = dz[i] >> 8;
                        if (u24 != 0u)
                        {
                            int bits = popcount24(u24);
                            u32 true_U = ((cur_t1[i] >> 8) + (cur_r1[i] >> 8)) & 0xFFFFFFu;
                            u32 pred_low = (bits == 24) ? 0xFFFFFFu : ((1u << (bits - 1)) - 1u);
                            u32 mask = (bits == 24) ? 0xFFFFFFu : ((1u << bits) - 1u);
                            c_bits += bits;
                            if ((true_U & mask) == pred_low) c_ok += bits;
                        }
                    }
                    carry_bits_total += (uint64_t)c_bits;
                    carry_bits_correct += (uint64_t)c_ok;

                    if (csv) fprintf(csv, "%d,1,R3_FIRST,%d,%d,%d,%d,0,0\n",
                                     k, t, byte_ok, c_bits, c_ok);
                }
                else
                {
                    /* Rare consecutive double-hit on adjacent cycles */
                    detected_ambig++;
                    if (csv) fprintf(csv, "%d,1,DOUBLE_HIT,%d,0,0,0,0,0\n", k, t);
                }
                break;
            }

            /* Shift history: [0] = t-1, [1] = t-2 */
            hist_r1_b0[1] = hist_r1_b0[0];
            hist_r1_b0[0] = cur_r1_b0;
            hist_r2_b0[1] = hist_r2_b0[0];
            hist_r2_b0[0] = cur_r2_b0;
        }

        if (!found && csv)
        {
            fprintf(csv, "%d,1,NO_HIT_IN_WINDOW,-1,0,0,0,0,0\n", k);
        }
    }

    if (csv) fclose(csv);

    printf("====================================================================\n");
    printf(" SNOW-V Partial Internal State Recovery Verification (N_keys = %d)\n", NUM_KEYS);
    printf("====================================================================\n");
    printf("Clean-init survival rate   : %d / %d (%.2f%%)\n",
           clean_init_keys, NUM_KEYS, 100.0 * clean_init_keys / NUM_KEYS);
    printf("Detected in <= %d blocks : %d / %d (%.2f%%)\n\n",
           MAX_BLOCKS, detected_total, clean_init_keys,
           clean_init_keys ? (100.0 * detected_total / clean_init_keys) : 0.0);

    printf("--- Step 1: Exact First-Hit State-Byte Recovery ---\n");
    printf("Signature A (R2-first -> R1^(t0)[0]=0x01) : %d / %d correct (%.2f%%)\n",
           correct_r2, detected_r2, detected_r2 ? (100.0 * correct_r2 / detected_r2) : 0.0);
    printf("Signature B (R3-first -> R2^(t0)[0]=0x01) : %d / %d correct (%.2f%%)\n",
           correct_r3, detected_r3, detected_r3 ? (100.0 * correct_r3 / detected_r3) : 0.0);
    printf("Combined exact byte recovery precision    : %d / %d (%.2f%%)\n",
           correct_r2 + correct_r3, detected_r2 + detected_r3,
           (detected_r2 + detected_r3) ? (100.0 * (correct_r2 + correct_r3) / (detected_r2 + detected_r3)) : 0.0);
    printf("Skipped consecutive double-hits           : %d\n\n", detected_ambig);

    printf("--- Step 2: Carry-Propagation & Byte-0 Filtering at t0 + 2 ---\n");
    printf("Carry-chain internal sum bits recovered   : %" PRIu64 " / %" PRIu64 " exact (%.2f%%)\n",
           carry_bits_correct, carry_bits_total,
           carry_bits_total ? (100.0 * carry_bits_correct / carry_bits_total) : 0.0);
    printf("Avg exact carry bits leaked per event     : %.2f bits\n",
           carry_eval_cases ? ((double)carry_bits_correct / carry_eval_cases) : 0.0);
    if (r2_b0_eval_cases > 0)
    {
        double avg_surv = (double)r2_b0_survivors_sum / r2_b0_eval_cases;
        printf("R2^(t0+1)[0] byte-0 true-key survival     : %d / %d (%.2f%%)\n",
               r2_b0_true_survived_cnt, r2_b0_eval_cases,
               100.0 * r2_b0_true_survived_cnt / r2_b0_eval_cases);
        printf("Avg surviving candidates (out of 256)     : %.2f (%.2f bits reduced)\n\n",
               avg_surv, log2(256.0 / avg_surv));
    }

    printf("--- Detection Rate vs. Theoretical 1 - (255/256)^(2N) ---\n");
    printf("%-10s | %-18s | %-18s\n", "Blocks (N)", "Empirical Rate", "Theoretical Rate");
    printf("-----------+--------------------+-------------------\n");
    for (int m = 0; m < 5; m++)
    {
        int N = milestones[m];
        double emp = clean_init_keys ? (100.0 * hits_by_milestone[m] / clean_init_keys) : 0.0;
        double theo = 100.0 * (1.0 - pow(255.0 / 256.0, 2.0 * N));
        printf("%-10d | %6.2f%% (%4d/%4d) | %6.2f%%\n",
               N, emp, hits_by_milestone[m], clean_init_keys, theo);
    }
    printf("\nDetailed per-key log saved to: state_recovery_verification.csv\n");
    return 0;
}
