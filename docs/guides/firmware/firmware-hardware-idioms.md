# Bare-metal hardware idiom lifting to C11 and Rust

`rewrite_firmware_hardware_idioms` (`rea rewrite-firmware-hardware-idioms`) lifts
bare-metal microcontroller and SoC machine-code idioms (`arm-thumb`, `arm-a32`,
`arm64`, `riscv32`, `riscv64`) from a local binary at an explicit `base_address`
into compilable **C11**, **`#![no_std]` Embedded Rust**, and macro-free
**Ghidra/IDA C `typedef struct` declarations** (`ghidra_c_types`) without
opening a session or executing target code.

## When to use it

Decompiled firmware functions frequently collapse volatile peripheral register
reads, bitfield clear/set masks, Cortex-M bit-band alias writes, status-bit
spinloops, and CPU barrier/CSR instructions into raw pointer casts and magic
constants. Use `rewrite_firmware_hardware_idioms` to:

- Recover peripheral `typedef struct` / `#[repr(C)]` layouts with explicit gap
  padding, C11 `_Static_assert(offsetof(...) == ...)` / Rust
  `core::mem::offset_of!` offset assertions, and `union` overlays when multiple
  access widths (`uint8_t` / `uint16_t` / `uint32_t` / `uint64_t`) target the
  same peripheral register offset.
- Invert ARM Cortex-M peripheral bit-band alias writes in
  `0x42000000..0x43ffffff` back to the underlying `0x40000000..0x400fffff`
  register address and bit index (`0..31`), emitting named `_Msk` bitfield
  operations when `svd_xml` declares the target bit.
- Lift read-modify-write sequences (`LDR`/`LW` + `BIC`/`ORR`/`AND`/`EOR`/`BFC`/`BFI`/`ORI`/`ANDI`/`XORI` + `STR`/`SW`)
  into `REA_MODIFY_REG(...)` and volatile Rust `read_*` / `write_*` calls.
- Recognize backward hardware status-bit polling loops (`TST`/`ANDS`/`LSLS` +
  `BEQ`/`BNE`/`BPL`/`BMI`, ARM64 `TBZ`/`TBNZ`, RISC-V `BEQ`/`BNE`/`C.BEQZ`/`C.BNEZ`)
  as `while (...)` spinloops (`core::hint::spin_loop()` in Rust).
- Translate privileged CPU synchronization and interrupt-control instructions
  (`CPSID`/`CPSIE`, `DSB`/`DMB`/`ISB`, `WFI`/`WFE`, `MSR`/`MRS`, RISC-V
  `CSRRW`/`CSRRS`/`CSRRC`, `FENCE`/`FENCE.I`) into CMSIS / `cortex_m` /
  `riscv` / `core::arch::asm!` intrinsics.
- Feed macro-free `generated_sources.ghidra_c_types` directly into
  `define_native_data_types` in an active Ghidra or IDA session so subsequent
  `decompile_procedure` calls render peripheral struct field accesses.

## CLI and MCP usage

```bash
rea rewrite-firmware-hardware-idioms firmware.bin \
  --architecture arm-thumb \
  --base-address 0x08000000 \
  --target-language both \
  --scan-offset 0 \
  --max-scan-bytes 65536

# Retain complete Evidence while emitting a bounded summary receipt
rea rewrite-firmware-hardware-idioms firmware.bin \
  --architecture riscv32 \
  --base-address 0x80000000 \
  --target-language rust \
  --detail summary \
  --evidence_output hw-idioms.evidence.json
```

In MCP, call `rewrite_firmware_hardware_idioms` with `path`, `architecture`, and
`base_address`, plus optional `target_language` (`"c11"`, `"rust"`, or
`"both"`), `scan_offset`, `max_scan_bytes`, `max_idioms`,
`max_representation_bytes`, `svd_xml`, `max_svd_xml_nodes`,
`max_svd_expanded_chars`, `max_file_bytes`, and `detail` (`"complete"` or
`"summary"`). When `detail: "summary"` is selected (or when omitted `detail`
exceeds the agent response budget), complete Evidence is retained and
synthesized peripherals, lifted idioms, and anomalies can be paged with
`inspect_analysis_view` (`kind: "firmware-hardware-idioms"`, collections
`peripherals`, `idioms`, and `anomalies`, or `kind: "evidence-json"`).

## Provenance and limitations

- Direct MMIO accesses, RMW sequences, and CPU control instructions carry
  `confidence: "observed"`; Cortex-M bit-band alias inversions carry
  `confidence: "derived"`; backward status-bit polling loops carry
  `confidence: "inferred"`.
- Peripherals matched through `svd_xml` report `attribution_basis: "explicit_svd"`;
  fixed architectural blocks (`SYSTICK`, `NVIC`, `SCB`, `MPU`, `DWT`, RISC-V
  `CLINT`/`PLIC`) report `attribution_basis: "architecture_manual"`; unmapped
  peripheral pages report `attribution_basis: "address_map_convention"`.
- Register constant and MMIO load provenance is tracked linearly within basic
  blocks and cleared at branches, calls, returns, and forward branch targets;
  cross-procedural pointer aliases or stack-spilled MMIO pointers require full
  dataflow decompilation.
