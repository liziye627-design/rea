# Firmware timers, interrupt controllers, and watchdogs

`rewrite_firmware_timers_and_watchdogs` (`rea rewrite-firmware-timers-and-watchdogs`) statically decodes bare-metal hardware timer, interrupt-controller, and watchdog initialization sequences from local ARM (`arm-thumb`, `arm-a32`) and RISC-V (`riscv32`, `riscv64`) firmware binaries at an explicit `base_address` and lifts them into portable C11 and `#![no_std]` Embedded Rust without opening an analysis session or executing target code.

## Reconstructed hardware subsystems

- **ARM Cortex-M SysTick (`0xE000E010`)**: Reconstructs `SYST_CSR` (`ENABLE`, `TICKINT`, `CLKSOURCE`), 24-bit `SYST_RVR` reload counts (`effective_ticks = RVR + 1`), and `SYST_CVR` clear-before-enable ordering. When `core_clock_hz` is supplied, derives `derived_tick_hz` and `derived_period_us`; otherwise both remain `null`.
- **ARM NVIC and `SCB->AIRCR` (`0xE000E100`..`0xE000ED0C`)**: Validates the mandatory `0x05FA` `VECTKEY` halfword on `SCB->AIRCR` `PRIGROUP` writes, decodes enabled/disabled external IRQs across `NVIC_ISER`/`NVIC_ICER` bitmaps and `NVIC_IPR` priority bytes, and resolves IRQ numbers against optional CMSIS-SVD `<interrupt>` entries.
- **RISC-V CLINT/ACLINT MTIMER, `mie`/`mstatus` CSRs, and PLIC**: Reconstructs 64-bit `mtimecmp` writes (checking RV32 split writes for the 3-step `mtimecmp_hi = 0xFFFFFFFF` race-prevention guard), `mie` (`MSIE`/`MTIE`/`MEIE`) CSR enables, and PLIC source priorities, enable bitmaps, and priority thresholds.
- **Hardware watchdogs (`IWDG` and SVD watchdog blocks)**: Tracks `0x5555` write-unlock, prescaler divider (`4..256`), 12-bit reload (`RLR`), window (`WINR`), `0xCCCC` start, and `0xAAAA` reload/kick sequences, deriving `derived_timeout_ms` when `watchdog_clock_hz` is provided.

## Audited hardware anomalies

- `systick_rvr_zero_disables_ticks`: `SYST_CSR.ENABLE` set while `SYST_RVR == 0` (counter never wraps).
- `systick_rvr_exceeds_24bit`: Value above `0x00FFFFFF` written to `SYST_RVR`.
- `systick_enabled_without_cvr_clear`: `SYST_CSR.ENABLE` set before clearing `SYST_CVR`.
- `aircr_invalid_vectkey`: `SCB->AIRCR` write without `0x05FA` in bits `[31:16]`.
- `rv32_mtimecmp_non_atomic_race`: RV32 split `mtimecmp` write without masking `mtimecmp_hi` to `0xFFFFFFFF` first.
- `watchdog_config_without_unlock`: Protected watchdog prescaler/reload write without preceding `0x5555` unlock key.
- `plic_enabled_with_zero_priority`: PLIC source enabled while its priority register is `0`.

## CLI and MCP usage

```sh
rea rewrite-firmware-timers-and-watchdogs ./firmware.bin \
  --architecture arm-thumb \
  --base-address 0x08000000 \
  --core-clock-hz 72000000 \
  --watchdog-clock-hz 32000 \
  --target-language both
```

Use `detail: "summary"` (or `inspect_analysis_view` with `kind: "firmware-timers-and-watchdogs"` and collection `timers`, `interrupt_channels`, `watchdogs`, or `anomalies`) to page large reports within bounded context.
