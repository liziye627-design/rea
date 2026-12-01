# Bare-metal startup, linker layout, and ISR synthesis

`synthesize_firmware_startup_and_isrs` (`rea synthesize-firmware-startup-and-isrs`)
reconstructs bare-metal runtime initialization, Flash/SRAM memory layout, GNU LD
`linker.ld`, `cortex-m-rt` / `riscv-rt` `memory.x`, C11 startup/vector source
(`startup_reconstructed.c`), and `#![no_std]` Embedded Rust runtime/ISR bindings
(`firmware_rt.rs`) from a local ARM M-profile (`armv6-m` through `armv8.1-m.main`)
or RISC-V (`riscv`) firmware image without opening a session or executing code.

## When to use it

Rebuilding a compilable C11 or `#![no_std]` Rust firmware crate from a stripped
binary image requires recovering the memory map, linker section copy/zero bounds,
early coprocessor setup, and exception/interrupt dispatch skeleton. Use
`synthesize_firmware_startup_and_isrs` to:

- Lift `Reset_Handler` / `_start` stages including `InitialSP` / `sp` (`x2`),
  RISC-V `__global_pointer$` (`gp` / `x3`), `SCB->CPACR` or `mstatus.FS` FPU
  enablement, `SCB->VTOR` or `mtvec` vector-base configuration, `.data`
  Flash-to-SRAM copy loops (`_sidata`, `_sdata`, `_edata`), `.bss`
  zero-initialization loops (`_sbss`, `_ebss`), and `SystemInit` / `main` boot
  subroutine calls.
- Classify every distinct active vector/trap handler (`reset_entry`,
  `infinite_trap_stub`, `return_stub`, `active_isr`, `out_of_image`) and recover
  peripheral IRQ-acknowledge MMIO writes (such as `TIM2->SR`, `EXTI->PR`,
  `NVIC->ICPR`, `PLIC` claim/complete, and `CLINT->MTIMECMP`).
- Synthesize ready-to-adapt `generated_project.gnu_linker_script` (`linker.ld`),
  `generated_project.rust_memory_x` (`memory.x`),
  `generated_project.c11_startup_source` (`g_pfnVectors` + `Reset_Handler` +
  weak/active ISRs), and `generated_project.rust_rt_source` (`#![no_std]`
  `cortex-m-rt` / `riscv-rt` skeleton).

## CLI and MCP usage

```bash
rea synthesize-firmware-startup-and-isrs firmware.bin \
  --architecture armv7e-m \
  --base-address 0x08000000 \
  --target-language both

# Retain complete Evidence while emitting a bounded summary receipt
rea synthesize-firmware-startup-and-isrs rv32_fw.bin \
  --architecture riscv \
  --base-address 0x80000000 \
  --boot-entry-offset 64 \
  --target-language rust \
  --detail summary \
  --evidence_output startup-isrs.evidence.json
```

In MCP, call `synthesize_firmware_startup_and_isrs` with `path`, `architecture`,
and `base_address`, plus optional `vector_table_offset`, `boot_entry_offset`,
`target_language` (`"c11"`, `"rust"`, or `"both"`), `max_vector_entries`,
`max_boot_scan_bytes`, `max_isr_handlers`, `max_isr_scan_bytes`,
`max_representation_bytes`, `svd_xml`, `max_svd_xml_nodes`,
`max_svd_expanded_chars`, `max_file_bytes`, and `detail` (`"complete"` or
`"summary"`). Retained Evidence can be paged via `inspect_analysis_view`
(`kind: "firmware-startup-isrs"`, collections `startup_stages`, `isr_handlers`,
and `anomalies`, or `kind: "evidence-json"`).

## Provenance and limitations

- `linker.ld` and `memory.x` report minimum Flash and RAM bounds established from
  the image size, `InitialSP`, and `.data` / `.bss` loops (`ram_basis`); total
  physical MCU Flash/SRAM bank capacity beyond those bounds is not encoded in
  raw binary bytes.
- Optional `svd_xml` binds external IRQ handler names and peripheral register
  names; unmapped IRQs retain numeric `IRQ<n>_IRQHandler` symbols.
