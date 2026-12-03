# Bare-metal startup and linker script reconstruction

`rewrite_firmware_startup_and_linker` (`rea rewrite-firmware-startup-and-linker`) statically decodes bare-metal `crt0` / `Reset_Handler` / `_start` initialization routines from local ARM (`arm-thumb`, `arm-a32`) and RISC-V (`riscv32`, `riscv64`) firmware binaries at an explicit `base_address` without executing target code.

## Reconstructed facts and outputs

- **Entry point & early CPU setup**: Recovers ARM M-profile `InitialSP` and `Reset_Handler` vector words, RISC-V `sp` (`x2`) and `gp` (`x3` `__global_pointer$`) materialization, `SCB->VTOR` / `mtvec` relocation writes, `SCB->CPACR` (`CP10`/`CP11`) / `mstatus.FS` FPU enablement, and `main` handoff targets.
- **Section initialization loops**: Disassembles `.data` Flash-to-SRAM (`LMA -> VMA`) copy loops and `.bss` SRAM zero-fill loops, deriving `FLASH` (`rx`) and `RAM` (`rwx`) linker regions (`caller_supplied` when `flash_size_bytes` / `sram_size_bytes` are provided, `derived_minimum` otherwise).
- **Startup hazard auditing**: Flags misaligned or out-of-SRAM initial stack pointers, overlapping `.data` `LMA`/`VMA` spans lacking `memmove` direction checks, unaligned word section bounds, FPU instructions issued before `CPACR`/`mstatus.FS` enablement, and misaligned `VTOR` writes.
- **Token-selective code and linker synthesis**: Emits GNU LD (`memory.ld`), Cargo `#![no_std]` (`memory.x`), C11 `Reset_Handler`/`_start`, and `#![no_std]` Rust startup routines; pass `target_language: "none"` or `linker_format: "none"` (or `detail: "summary"`) to keep agent context compact and page `section_loops`, `memory_regions`, `early_hardware_writes`, and `anomalies` via `inspect_analysis_view`.
