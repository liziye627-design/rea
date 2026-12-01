# Bare-metal MPU and PMP memory protection reconstruction

`rewrite_firmware_memory_protection` (`rea rewrite-firmware-memory-protection`)
statically decodes bare-metal hardware memory isolation configurations from a
local firmware binary or boot slice at a caller-supplied `base_address`, audits
protection anomalies, and lifts the configuration into C11 and `#![no_std]`
Embedded Rust without opening a binary session or executing target code.

## Supported architectures and protection units

- **ARMv7-M PMSAv7 MPU** (`arm-thumb`, `arm-a32` at `0xE000ED90`): decodes
  `MPU_CTRL` (`ENABLE`, `HFNMIENA`, `PRIVDEFENA`), `MPU_RNR`, `MPU_RBAR`
  (including inline `VALID` + `REGION` selection and `RBAR_A1..A3` aliases), and
  `MPU_RASR` (`SIZE` $2^{\text{SIZE}+1}$, `SRD` sub-region disable mask, `AP`
  privileged/unprivileged access matrix, `XN` execute-never, and `TEX/C/B/S`
  cacheability/shareability attributes).
- **ARMv8-M PMSAv8 MPU** (`arm-thumb`, `arm-a32` at `0xE000ED90` and Non-Secure
  alias `0xE002ED90`): decodes `MPU_RBAR` (`BASE[31:5]`, `SH`, `AP`, `XN`),
  `MPU_RLAR` (`LIMIT[31:5]`, `AttrIndx`, `EN`), and `MPU_MAIR0` / `MPU_MAIR1`
  attribute indirection bytes. `mpu_architecture_variant` defaults to `"auto"`
  (selecting PMSAv8 when `MAIR0`/`MAIR1` or `0xE002ED90` writes are observed)
  and accepts explicit `"armv7m_pmsav7"` or `"armv8m_pmsav8"`.
- **RISC-V Machine-Mode PMP** (`riscv32`, `riscv64` CSRs `pmpcfg0..15`
  `0x3A0..0x3AF` and `pmpaddr0..63` `0x3B0..0x3EF`): reconstructs physical byte
  ranges for `OFF`, `TOR` (`[pmpaddr_{i-1} << 2, pmpaddr_i << 2)`), `NA4`
  (4-byte), and `NAPOT` (trailing-ones power-of-two mask), plus `R`/`W`/`X` and
  `L` (locked / Machine-mode enforced) semantics.

## Security and hardware anomalies

Each reconstructed table is audited for:

- `writable_and_executable_region`: W^X violations where an enabled region is
  both writable and executable.
- `overlapping_protection_regions`: overlapping enabled regions, noting
  hardware resolution semantics (MemManage fault on ARMv8-M PMSAv8, higher
  region index precedence on ARMv7-M PMSAv7, lower entry index precedence on
  RISC-V PMP).
- `unlocked_pmp_mmode_bypass`: enabled RISC-V PMP entries that leave `L=0`,
  allowing Machine-mode code to bypass PMP checks.
- `reserved_pmp_rw_encoding`: RISC-V PMP entries setting `R=0, W=1`.
- `unaligned_mpu_region_base` and `invalid_mpu_region_size`: ARM MPU base/size
  encoding violations.
- `disabled_mpu_with_configured_regions` and `missing_mpu_barrier_sequence`:
  regions programmed without setting `MPU_CTRL.ENABLE` or without completing a
  `DSB` + `ISB` barrier sequence.

## CLI and MCP usage

```bash
rea rewrite-firmware-memory-protection ./firmware.bin \
  --architecture arm-thumb \
  --base-address 0x08000000 \
  --target-language both \
  --json
```

When `svd_xml` is supplied, covered `<peripheral>` blocks are listed on each
region (`covered_peripherals`), while `Evidence.parameters` stores only
`svd_xml_sha256`. Over-budget results or `detail: "summary"` retain complete
Evidence for `inspect_analysis_view` with `kind: "firmware-memory-protection"`
(`collection: "regions"` or `"anomalies"`).

## Scope and limitations

Static linear instruction scanning recovers constant-propagated MMIO stores and
CSR writes within `[scan_offset, scan_offset + max_scan_bytes)`. Dynamic region
tables switched at runtime by an RTOS scheduler or S-mode page tables (`satp`)
are not observed from static image bytes alone.
