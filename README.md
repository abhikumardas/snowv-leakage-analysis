# SNOW-V Persistent Fault Analysis (PFA)

> **Quantifying information-theoretic leakage in the SNOW-V stream cipher under hardware-level persistent S-box fault injection.**

This repository provides the implementation and statistical framework for identifying side-channel leakage in **SNOW-V**. By utilizing persistent fault models, this research characterizes statistical biases in keystream differentials, quantifies entropy loss using bias-corrected **Mutual Information (MI)**, evaluates multi-position and multi-entry S-box fault sensitivity, and verifies partial internal-state recovery.

## 🎓 Research Context
- **Institution:** Indian Institute of Technology (IIT) Indore
- **Department:** Department of Mathematics
- **Focus:** Hardware Security, Cryptanalysis, SNOW-V Stream Cipher

---

## 📂 Repository Structure

```text
├── 01_reference_model/
│   └── snowv_reference.c               # Reference C implementation of fault-free SNOW-V
├── 02_single_sbox_leakage/
│   └── snowv_sbox_strong_fault_model.c # Baseline single-entry S-box fault model (S'[0x01] = 0x63)
├── 03_multi_sbox_comparison/
│   ├── snowv_16x16_position_loop.c     # 16x16 sweep across all non-trivial S-box table entries
│   └── snowv_multi_fault_sbox.c        # Multi-entry S-box fault sensitivity (k = 1, 2, 3, 4, 8)
├── 04_state_recovery_attack/
│   └── snowv_state_recovery_verify.c   # Empirical partial internal-state recovery verification
├── scripts/
│   ├── snowv_bit_bias_analysis.m       # Bit-level bias analysis (ε = |p - 0.5|)
│   ├── snowv_byte_bias_analysis.m      # Byte-level distribution and frequency analysis
│   └── snow_v_mi_analysis.m            # Per-byte Mutual Information (MI) & Miller-Madow bounds
├── LFSR Polynomial Primitive Check     # Verification of LFSR_A and LFSR_B feedback polynomials
├── LICENSE                             # MIT License
└── .gitignore                          # Standard exclusions for data logs (.txt, .mat)
```

---

## ⚙️ How It Works

### 1 — Keystream Generation (C)

The analysis begins by generating two keystreams using identical **Key–IV pairs** to isolate the fault impact.

| Stream | Description |
|--------|-------------|
| Zc (Clean) | Reference fault-free keystream (`01_reference_model/snowv_reference.c`) |
| Zf (Faulty) | Keystream with persistent S-box fault(s) injected into R2 / R3 AES rounds |

The specific cycles where the persistent fault is active are logged to `fault_positions_key_n.txt` to ensure precise alignment during analysis. Additional sweeps in `03_multi_sbox_comparison/` generalize single-entry corruption across all 255 non-trivial `(row, col)` S-box coordinates (`snowv_16x16_position_loop.c`) and multi-entry corruptions `k ∈ {1, 2, 3, 4, 8}` (`snowv_multi_fault_sbox.c`).

---

### 2 — Differential Analysis
We focus exclusively on the XOR differential between the two streams:

ΔZ = Zc XOR Zf

The analysis pipeline automatically discards transient phases and only retains samples where the **persistent fault** actively influences the output.

---

### 3 — Bias & Information-Theoretic Analysis (MATLAB)

The analysis is performed over:

- 500+ independent trials  
- Each with $10^6$ keystream samples  
- Totaling 3.9M+ fault-hit observations  

---

#### A. Bit-Level Bias
We calculate the bias $\epsilon$ for every bit position:

ε = |p − 0.5|

- `ε ≈ 0` → output is pseudorandom
- `ε > 0` → statistical bias present
- persistent `ε > 0` → **internal state leakage confirmed**

#### B. Byte-Level & MI Analysis
- **Byte Bias:** Measures the deviation of 8-bit blocks from the uniform distribution $\frac{1}{256}$.
- **Mutual Information:** Quantifies the exact bits of entropy leaked from the $T_1$ register into the $\Delta Z$ differential, paired with Miller–Madow finite-sample bias correction $B_{\text{MM}}(N)$ and 99% Hoeffding / McDiarmid confidence margins.

---

### 4 — Partial Internal-State Recovery Verification (C)

`04_state_recovery_attack/snowv_state_recovery_verify.c` verifies running-phase state recovery across 1,000 random 256-bit keys:
- **First-Hit Byte Recovery:** Detects the deterministic `MixColumns` differential signature `(0x211F1F3E, 0, 0, 0)` in `ΔZ` (without external timing synchronization) to recover internal FSM byte `R1[0] = 0x01` (or `R2[0] = 0x01` for `R3`-first hits).
- **Carry & Candidate Filtering:** Recovers exact low-order bits of the internal 24-bit modular sum `((T1 >> 8) + (R1 >> 8)) mod 2^24` and narrows candidate hypotheses for `R2[0]`.

---

## 📂 Output Files

| File | Contents |
|------|----------|
| `bit_bias_avg.csv` | Aggregated bit-level bias matrix |
| `byte_bias.csv` | Byte-level distribution data |
| `FINAL_MI_STATISTICS.txt` | Mean, standard deviation, and bias-corrected MI leakage |
| `sbox_16x16_forensics.csv` | Fault activation counts across all 255 S-box table positions |
| `multi_fault_forensics.csv` | Fault activation counts for multi-entry faults (`k = 1, 2, 3, 4, 8`) |
| `state_recovery_verification.csv` | Per-key detection cycle, recovered byte accuracy, and candidate reduction |

---

## 🚀 Usage

### Requirements
- **Compiler:** GCC (with `-O3` optimization) for C simulations and verification.
- **Data:** Generated `.txt` keystream files (clean, faulty, and fault-position logs) in the working directory.
- **Software:** MATLAB R2024b or later.

### Execution

1. Compile and run the C simulations / state-recovery verification:
```bash
# Partial internal-state recovery verification
gcc -O3 04_state_recovery_attack/snowv_state_recovery_verify.c -lm -o state_recovery_verify
./state_recovery_verify

# Multi-entry S-box fault comparison (k = 1, 2, 3, 4, 8)
gcc -O3 03_multi_sbox_comparison/snowv_multi_fault_sbox.c -o multi_fault_sbox
./multi_fault_sbox
```

2. Run the MATLAB analysis scripts in sequence:
```matlab
% 1. Analyze bit-level biases
run('scripts/snowv_bit_bias_analysis.m')

% 2. Analyze byte-level distribution
run('scripts/snowv_byte_bias_analysis.m')

% 3. Calculate Mutual Information leakage & finite-sample bounds
run('scripts/snow_v_mi_analysis.m')
```

---

## 📄 License
This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
