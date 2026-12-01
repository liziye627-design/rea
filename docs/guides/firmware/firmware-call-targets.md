# Firmware subroutine call-target and prologue disassembly

Headerless bare-metal firmware dumps carry no symbol table or `.eh_frame` unwind metadata, so deep analysis from a single reset vector can miss subroutines entered via RTOS task tables, command dispatch tables, or unreached driver layers. `inspect_firmware_call_targets` (`rea inspect-firmware-call-targets`) disassembles direct subroutine call instructions and ABI stack-frame/link-register prologues offline from a local regular file without executing code or starting Ghidra, IDA, Hopper, or Rizin.

## Supported architectures

| `architecture`          | Minimum alignment | Address space             | Decoded direct calls                                                                                                 | Recognized ABI prologues                                                                                            |
| ----------------------- | ----------------- | ------------------------- | -------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `arm-thumb`             | 2 bytes           | `0x0..0xffffffff`         | 32-bit Thumb `BL` (Thumb target) and `BLX` (4-byte aligned ARM interworking target)                                  | 16-bit `PUSH {..., lr}`, 32-bit `PUSH.W {..., lr}`, `STR.W lr, [sp, #-imm]!`                                        |
| `arm-a32`               | 4 bytes           | `0x0..0xffffffff`         | Conditional/unconditional `BL` (ARM target) and `BLX` (Thumb interworking target)                                    | `PUSH {..., lr}` (`STMDB sp!, ...`) and single-register `PUSH {lr}`                                                 |
| `arm64`                 | 4 bytes           | `0x0..0xffffffffffffffff` | `BL` (signed 28-bit PC-relative offset)                                                                              | `STP x29, x30, [sp, #-imm]!`, `PACIASP`/`PACIBSP`/`BTI` + frame setup, `SUB sp, sp, #imm; STP x29, x30, [sp, #off]` |
| `riscv32`               | 2 bytes           | `0x0..0xffffffff`         | 32-bit `JAL ra` / `JAL t0` and 16-bit RV32C `C.JAL` (`JAL x0` unconditional jumps excluded)                          | `ADDI sp, sp, -imm`, `C.ADDI16SP`, or `C.ADDI sp` paired with `SW ra, off(sp)` or `C.SWSP ra`                       |
| `riscv64`               | 2 bytes           | `0x0..0xffffffffffffffff` | 32-bit `JAL ra` / `JAL t0` (`0x2001` quadrant `01` `C.ADDIW` is not misdecoded as `C.JAL`)                           | `ADDI sp, sp, -imm`, `C.ADDI16SP`, or `C.ADDI sp` paired with `SD ra, off(sp)` or `C.SDSP ra`                       |
| `mips32le` / `mips32be` | 4 bytes           | `0x0..0xffffffff`         | `JAL` (256 MiB region) and `BAL`/`BGEZAL`/`BLTZAL`, skipping delay slots and `bal .+8` PIC PC-materialization idioms | `ADDIU $sp, $sp, -imm` paired with `SW $ra, off($sp)` outside branch delay slots                                    |

## CLI and MCP usage

```bash
rea inspect-firmware-call-targets /path/to/firmware.bin \
  --architecture arm-thumb \
  --base-address 0x08000000
```

To include standalone ABI prologues with zero direct callers (for example, interrupt handlers or dispatch-table callbacks) and filter out external ROM targets:

```bash
rea inspect-firmware-call-targets /path/to/firmware.bin \
  --architecture riscv32 \
  --base-address 0x80000000 \
  --include-uncalled-prologues \
  --in-image-only
```

## Seeding Ghidra raw-binary sessions

Each returned candidate in `targets` carries `ghidra_seed_line` formatted in the canonical `REA_GHIDRA_SEED_FILE` syntax (`0x<hex>\tfunction`) when the target lies inside `[base_address, base_address + artifact.bytes)` and matches the primary ISA state of `architecture`. Cross-mode ARM/Thumb `BLX` targets and out-of-image targets keep `ghidra_seed_line: null` because `REA_GHIDRA_SEED_FILE` disassembles in the program's default ISA state.

## Summary delivery and `inspect_analysis_view`

When `detail: "summary"` is requested or the complete result exceeds the active agent result budget, REA retains complete Evidence and returns a bounded summary (`retained_target_count`, `retained_call_site_count`, `counts`). Page through `targets`, `call_sites`, or `anomalies` with `inspect_analysis_view`:

```json
{
  "source": { "kind": "retained-evidence", "evidence_id": "ev:..." },
  "view": {
    "kind": "firmware-call-targets",
    "collection": "targets",
    "offset": 0,
    "limit": 64
  }
}
```

## Limits and recovery

- `max_file_bytes` (default `67108864`, max `268435456`): caller-adjustable file size admission limit.
- `max_distinct_targets` (default `65536`, max `262144`): caller-adjustable bound on distinct tracked call/prologue targets in memory.
- `max_scan_bytes` (default `1048576`, max `16777216`), `max_targets` (default `1024`, max `16384`), and `max_call_sites` (default `1024`, max `16384`): bound the scanned slice and inline arrays while recording partial coverage and `omitted_targets` / `omitted_call_sites` counts.
