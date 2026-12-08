/*
 * ============================================================================
 * SNOW-V 32-Bit Reference Implementation: 16x16 Single-Entry S-Box Fault Sweep
 * ============================================================================
 *
 * Reference Specification:
 *   Ekdahl, P., Johansson, T., Maximov, A., & Yang, J. (2019).
 *   "A new SNOW stream cipher called SNOW-V."
 *   IACR Transactions on Symmetric Cryptology (ToSC), 2019(3), 1-42.
 *
 * Persistent Fault Model:
 *   - Evaluates single-entry persistent lookup-table corruption across all
 *     255 non-trivial coordinates (row, col) in {0..15}^2 \ {(0,0)} of the
 *     256-byte Rijndael S-box (index pos = 16*row + col).
 *   - For each target index pos, defines SBox_faulty[pos] = 0x63 while leaving
 *     all remaining 255 S-box entries unaltered (index 0x00 is skipped as
 *     SBox[0x00] == 0x63 natively).
 *   - Spatial Injection Constraint: The corrupted lookup table is applied
 *     exclusively to byte lane (0,0) of the 128-bit AES round state in both
 *     FSM updates (R2 and R3), while the remaining 15 byte lanes execute
 *     fault-free S-box substitutions.
 *
 * Output Artifacts (Compatible with Downstream MATLAB Analysis Scripts):
 *   1. keystream_clean.txt            : Fault-free 128-bit keystream blocks
 *   2. t1_values.txt                  : Running-phase LFSR_B tap words (T1)
 *   3. keystream_faulty_rX_cY.txt     : Faulty 128-bit keystream for (row, col)
 *   4. fault_positions_rX_cY.txt      : Cycle index and target register (R2/R3)
 *                                       for each effective fault activation
 *   5. sbox_16x16_forensics.csv       : Aggregate activation counts across the
 *                                       16x16 S-box grid
 * ============================================================================
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <inttypes.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;

/* ------------------ Simulation & Grid Sweep Configuration ------------------ */
#define NUM_SAMPLES 1000000   /* Running-phase 128-bit keystream blocks (N = 10^6) */
#define START_ROW   0         /* Starting S-box row index in {0..15}               */
#define END_ROW     15        /* Ending S-box row index in {0..15}                 */
#define START_COL   0         /* Starting S-box column index in {0..15}            */
#define END_COL     15        /* Ending S-box column index in {0..15}              */

/* ------------------ Fault Injection & Forensics State ---------------------- */
static int fault_active = 0;         /* 0 = fault-free baseline, 1 = fault enabled */
static int aes_round = 0;            /* 1 = R2 update, 2 = R3 update, 0 = inactive */
static FILE *ffaultlog = NULL;       /* Active fault-hit cycle log handle          */
static FILE *ft1 = NULL;             /* Internal tap word T1 log handle            */

static uint64_t fault_total = 0;     /* Total effective fault activations          */
static uint64_t fault_init = 0;      /* Fault activations during init (t < 16)     */
static uint64_t fault_run = 0;       /* Fault activations during running (t >= 16) */
static uint64_t fault_R2 = 0;        /* Effective fault hits in AES_R for R2       */
static uint64_t fault_R3 = 0;        /* Effective fault hits in AES_R for R3       */
static uint64_t keystream_counter = 0;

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

/* Working faulty S-box updated dynamically for each (row, col) sweep step */
static u8 SBox_faulty[256];

/* SNOW-V byte transposition permutation Sigma and zero AES round keys */
static const u8 Sigma[16]   = {0,4,8,12,1,5,9,13,2,6,10,14,3,7,11,15};
static const u32 AesKey1[4] = {0,0,0,0};
static const u32 AesKey2[4] = {0,0,0,0};

#define MAKEU32(a,b) (((u32)(a) << 16) | ((u32)(b)))
#define MAKEU16(a,b) (((u16)(a) << 8)  | ((u16)(b)))

/* ------------------ SNOW-V Internal State (896 Bits Total) ----------------- */
static u16 A[16], B[16];         /* Two 256-bit LFSRs (16 x 16-bit cells each) */
static u32 R1[4], R2[4], R3[4];  /* Three 128-bit FSM registers (4 x 32-bit)  */

/* ------------------ Finite Field Reduction Polynomials --------------------- */
/* Define F_{2^16} extensions via roots alpha (LFSR_A) and beta (LFSR_B)     */
#define A_POLY      0x990Fu   /* Forward reduction mask for multiplication by alpha      */
#define A_POLY_INV  0xCC87u   /* Inverse reduction mask for multiplication by alpha^{-1} */
#define B_POLY      0xC963u   /* Forward reduction mask for multiplication by beta       */
#define B_POLY_INV  0xE4B1u   /* Inverse reduction mask for multiplication by beta^{-1}  */

/* Multiply an element v in F_{2^16} by generator x (alpha or beta) */
static inline u16 mul_x(u16 v, u16 poly)
{
    return (v & 0x8000u) ? (u16)((v << 1) ^ poly) : (u16)(v << 1);
}

/* Multiply an element v in F_{2^16} by inverse generator x^{-1} */
static inline u16 mul_x_inv(u16 v, u16 poly_inv)
{
    return (v & 0x0001u) ? (u16)((v >> 1) ^ poly_inv) : (u16)(v >> 1);
}

/* ------------------ Sigma Byte Permutation --------------------------------- */
/* Applies the 16-byte matrix transpose permutation Sigma to a 128-bit word */
static void permute_sigma(u32 *state)
{
    u8 tmp[16];
    for (int i = 0; i < 16; i++)
        tmp[i] = (u8)(state[Sigma[i] >> 2] >> ((Sigma[i] & 3) << 3));

    for (int i = 0; i < 4; i++)
    {
        state[i] = MAKEU32(MAKEU16(tmp[4 * i + 3], tmp[4 * i + 2]),
                           MAKEU16(tmp[4 * i + 1], tmp[4 * i]));
    }
}

/* ------------------ Single AES Encryption Round (FSM Layer) ---------------- */
/* Executes SubBytes -> ShiftRows -> MixColumns -> AddRoundKey (zero key).   */
/* Under fault_active == 1, injects SBox_faulty exclusively at state(0,0).     */
static void aes_enc_round(u32 *result, const u32 *state, const u32 *roundKey)
{
    #define ROTL32(word32, offset) (((word32) << (offset)) | ((word32) >> (32 - (offset))))
    #define SB(index, offset) (((u32)(sb[(index) % 16])) << ((offset) * 8))
    #define MKSTEP(j) \
        w = SB(j * 4 + 0, 3) | SB(j * 4 + 5, 0) | SB(j * 4 + 10, 1) | SB(j * 4 + 15, 2); \
        t = ROTL32(w, 16) ^ ((w << 1) & 0xfefefefeUL) ^ (((w >> 7) & 0x01010101UL) * 0x1b); \
        result[j] = roundKey[j] ^ w ^ t ^ ROTL32(t, 8)

    u32 w, t;
    u8 sb[16];

    for (int i = 0; i < 4; i++)
    {
        for (int j = 0; j < 4; j++)
        {
            u8 x = (u8)((state[i] >> (j * 8)) & 0xffu);
            u8 y_correct = SBox[x];
            u8 y_faulty  = SBox_faulty[x];

            /* Inject fault ONLY at byte lane (0,0); other 15 lookups remain intact */
            if (fault_active && i == 0 && j == 0)
            {
                sb[i * 4 + j] = y_faulty;

                /* Record forensics strictly when lookup hits corrupted entry */
                if (y_faulty != y_correct)
                {
                    fault_total++;

                    if (keystream_counter < 16)
                        fault_init++;
                    else
                        fault_run++;

                    if (aes_round == 1)
                    {
                        fault_R2++;
                        if (ffaultlog)
                            fprintf(ffaultlog, "%" PRIu64 " R2\n", keystream_counter);
                    }
                    else if (aes_round == 2)
                    {
                        fault_R3++;
                        if (ffaultlog)
                            fprintf(ffaultlog, "%" PRIu64 " R3\n", keystream_counter);
                    }
                }
            }
            else
            {
                sb[i * 4 + j] = y_correct;
            }
        }
    }

    MKSTEP(0);
    MKSTEP(1);
    MKSTEP(2);
    MKSTEP(3);

    #undef MKSTEP
    #undef SB
    #undef ROTL32
}

/* ------------------ Finite State Machine (FSM) Update ---------------------- */
/* Updates R1 via 32-bit modular addition and Sigma, then advances R3 and R2  */
/* via two full 128-bit AES encryption rounds.                                */
static void fsm_update(void)
{
    u32 R1temp[4];
    memcpy(R1temp, R1, sizeof(R1));

    for (int i = 0; i < 4; i++)
    {
        u32 T2 = MAKEU32(A[2 * i + 1], A[2 * i]);
        R1[i] = (T2 ^ R3[i]) + R2[i];
    }
    permute_sigma(R1);

    /* Update R3 <- AES_R(R2, 0) */
    aes_round = 2;
    aes_enc_round(R3, R2, AesKey2);

    /* Update R2 <- AES_R(R1_old, 0) */
    aes_round = 1;
    aes_enc_round(R2, R1temp, AesKey1);

    aes_round = 0;
}

/* ------------------ Coupled LFSR_A / LFSR_B Update ------------------------- */
/* Clocks both 256-bit LFSRs by 8 internal 16-bit steps (128 bits total)      */
static void lfsr_update(void)
{
    for (int i = 0; i < 8; i++)
    {
        u16 u = mul_x(A[0], A_POLY) ^ A[1] ^ mul_x_inv(A[8], A_POLY_INV) ^ B[0];
        u16 v = mul_x(B[0], B_POLY) ^ B[3] ^ mul_x_inv(B[8], B_POLY_INV) ^ A[0];

        for (int j = 0; j < 15; j++)
        {
            A[j] = A[j + 1];
            B[j] = B[j + 1];
        }
        A[15] = u;
        B[15] = v;
    }
}

/* ------------------ 128-Bit Keystream Block Generation --------------------- */
/* Computes z_t = (T1 + R1) ^ R2 word-wise, logs running-phase T1 tap bytes,  */
/* and advances the FSM and coupled LFSR registers.                           */
static void keystream(u8 *z)
{
    keystream_counter++;
    for (int i = 0; i < 4; i++)
    {
        u32 T1 = MAKEU32(B[2 * i + 9], B[2 * i + 8]);

        if (!fault_active && keystream_counter > 16 && ft1)
        {
            fprintf(ft1, "%02x %02x %02x %02x ",
                    (u8)((T1 >> 0)  & 0xffu),
                    (u8)((T1 >> 8)  & 0xffu),
                    (u8)((T1 >> 16) & 0xffu),
                    (u8)((T1 >> 24) & 0xffu));
        }

        u32 v = (T1 + R1[i]) ^ R2[i];
        z[i * 4 + 0] = (u8)((v >> 0)  & 0xffu);
        z[i * 4 + 1] = (u8)((v >> 8)  & 0xffu);
        z[i * 4 + 2] = (u8)((v >> 16) & 0xffu);
        z[i * 4 + 3] = (u8)((v >> 24) & 0xffu);
    }

    if (!fault_active && keystream_counter > 16 && ft1)
    {
        fprintf(ft1, "\n");
    }

    fsm_update();
    lfsr_update();
}

/* ------------------ Key / IV Initialization (16 Warm-Up Cycles) ------------ */
/* Loads 256-bit key and 128-bit IV, folds 16 warm-up blocks into A[8..15],   */
/* and XORs K_low (round 15) and K_high (round 16) into FSM register R1.      */
static void keyiv_setup(const u8 *key, const u8 *iv, int is_aead_mode)
{
    for (int i = 0; i < 8; i++)
    {
        A[i]     = MAKEU16(iv[2 * i + 1], iv[2 * i]);
        A[i + 8] = MAKEU16(key[2 * i + 1], key[2 * i]);
        B[i]     = 0x0000u;
        B[i + 8] = MAKEU16(key[2 * i + 17], key[2 * i + 16]);
    }

    if (is_aead_mode == 1)
    {
        B[0] = 0x6C41; B[1] = 0x7865; B[2] = 0x6B45; B[3] = 0x2064;
        B[4] = 0x694A; B[5] = 0x676E; B[6] = 0x6854; B[7] = 0x6D6F;
    }

    for (int i = 0; i < 4; i++)
        R1[i] = R2[i] = R3[i] = 0x00000000u;

    for (int i = 0; i < 16; i++)
    {
        u8 z[16];
        keystream(z);
        for (int j = 0; j < 8; j++)
            A[j + 8] ^= MAKEU16(z[2 * j + 1], z[2 * j]);

        if (i == 14)
        {
            for (int j = 0; j < 4; j++)
                R1[j] ^= MAKEU32(MAKEU16(key[4 * j + 3], key[4 * j + 2]),
                                 MAKEU16(key[4 * j + 1], key[4 * j + 0]));
        }
        if (i == 15)
        {
            for (int j = 0; j < 4; j++)
                R1[j] ^= MAKEU32(MAKEU16(key[4 * j + 19], key[4 * j + 18]),
                                 MAKEU16(key[4 * j + 17], key[4 * j + 16]));
        }
    }
}

/* ------------------ Main Entry Point --------------------------------------- */
int main(void)
{
    u8 key[32];
    u8 iv[16];
    u8 z[16];
    unsigned int w;

    printf("--- SNOW-V 16x16 S-Box Fault Position Loop ---\n\n");

    printf("Enter 32 bytes of key in hex (64 hex chars):\n");
    for (int i = 0; i < 32; i++)
    {
        if (scanf("%2x", &w) != 1)
        {
            fprintf(stderr, "Error: invalid 256-bit key hex input.\n");
            return 1;
        }
        key[i] = (u8)w;
    }

    printf("Enter 16 bytes of IV in hex (32 hex chars):\n");
    for (int i = 0; i < 16; i++)
    {
        if (scanf("%2x", &w) != 1)
        {
            fprintf(stderr, "Error: invalid 128-bit IV hex input.\n");
            return 1;
        }
        iv[i] = (u8)w;
    }

    /* ================= PHASE 1: FAULT-FREE BASELINE (RUN ONCE) ============= */
    FILE *fclean = fopen("keystream_clean.txt", "w");
    ft1 = fopen("t1_values.txt", "w");
    if (!fclean || !ft1)
    {
        fprintf(stderr, "Error opening baseline output files.\n");
        if (fclean) fclose(fclean);
        if (ft1) fclose(ft1);
        return 1;
    }

    fault_active = 0;
    keystream_counter = 0;
    keyiv_setup(key, iv, 0);

    for (int n = 0; n < NUM_SAMPLES; n++)
    {
        keystream(z);
        for (int j = 0; j < 16; j++)
            fprintf(fclean, "%02x ", z[j]);
        fprintf(fclean, "\n");
    }
    fclose(fclean);
    fclose(ft1);
    ft1 = NULL;
    printf("Clean baseline run complete.\n\n");

    /* ================= PHASE 2: 16x16 S-BOX POSITION SWEEP ================= */
    FILE *fsummary = fopen("sbox_16x16_forensics.csv", "w");
    if (fsummary)
    {
        fprintf(fsummary, "row,col,pos_hex,orig_val,new_val,fault_total,fault_init,fault_run,fault_R2,fault_R3\n");
    }

    for (int row = START_ROW; row <= END_ROW; row++)
    {
        for (int col = START_COL; col <= END_COL; col++)
        {
            int pos = row * 16 + col;

            /* Skip (0,0) since SBox[0x00] == 0x63 natively (no state perturbation) */
            if (pos == 0)
                continue;

            /* Construct faulty S-box: SBox_faulty[pos] = 0x63, all else unchanged */
            memcpy(SBox_faulty, SBox, sizeof(SBox));
            SBox_faulty[pos] = 0x63;

            char fname_faulty[64];
            char fname_log[64];
            snprintf(fname_faulty, sizeof(fname_faulty), "keystream_faulty_r%X_c%X.txt", row, col);
            snprintf(fname_log,    sizeof(fname_log),    "fault_positions_r%X_c%X.txt",  row, col);

            FILE *ffaulty = fopen(fname_faulty, "w");
            ffaultlog = fopen(fname_log, "w");
            if (!ffaulty || !ffaultlog)
            {
                fprintf(stderr, "Error opening output files for row=%X, col=%X.\n", row, col);
                if (ffaulty) fclose(ffaulty);
                if (ffaultlog) fclose(ffaultlog);
                if (fsummary) fclose(fsummary);
                return 1;
            }

            /* Reset per-position simulation counters */
            fault_active = 1;
            keystream_counter = 0;
            fault_total = 0;
            fault_init = 0;
            fault_run = 0;
            fault_R2 = 0;
            fault_R3 = 0;

            keyiv_setup(key, iv, 0);

            for (int n = 0; n < NUM_SAMPLES; n++)
            {
                keystream(z);
                for (int j = 0; j < 16; j++)
                    fprintf(ffaulty, "%02x ", z[j]);
                fprintf(ffaulty, "\n");
            }

            fclose(ffaulty);
            fclose(ffaultlog);
            ffaultlog = NULL;

            printf("[r=%X, c=%X | pos=0x%02X: 0x%02X -> 0x63] total=%" PRIu64
                   " (init=%" PRIu64 ", run=%" PRIu64 ", R2=%" PRIu64 ", R3=%" PRIu64 ")\n",
                   row, col, pos, SBox[pos], fault_total, fault_init, fault_run, fault_R2, fault_R3);

            if (fsummary)
            {
                fprintf(fsummary, "%d,%d,0x%02X,0x%02X,0x63,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",
                        row, col, pos, SBox[pos], fault_total, fault_init, fault_run, fault_R2, fault_R3);
            }
        }
    }

    if (fsummary) fclose(fsummary);
    printf("\nDone.\n");
    return 0;
}
