# Bare-metal clock-tree PLL and GPIO pinmux reconstruction

`rewrite_firmware_clock_and_pinmux` (`rea rewrite-firmware-clock-and-pinmux`)
solves bare-metal PLL and bus prescaler clock domains (`SYSCLK`, `HCLK`,
`PCLK1`, `PCLK2`, `PLL48CLK`, `CORECLK`) and lifts GPIO alternate-function
pinmux configurations (`arm-thumb`, `arm-a32`, `arm64`, `riscv32`, `riscv64`)
directly from a local firmware binary into C11 HAL configuration calls
(`c11_clock_pinmux_source`) and `#![no_std]` Embedded Rust pinmux builders
(`rust_clock_pinmux_source`) without opening a session or executing code.

## When to use it

Recovering peripheral baud rates and board schematics from a stripped MCU dump
requires knowing the exact system/bus clock frequencies and which physical GPIO
pins route to UART, SPI, I2C, CAN, USB, or SWD peripherals. Use
`rewrite_firmware_clock_and_pinmux` to:

- Solve **PLL multipliers/dividers and bus prescalers** across STM32F4/F7
  (`RCC_PLLCFGR`, `RCC_CFGR`, `FLASH_ACR`), STM32F1/GD32 (`RCC_CFGR`), and
  SiFive FE310 (`PRCI_HFROSCCFG`, `PRCI_PLLCFG`, `PRCI_PLLOUTDIV`), deriving
  exact frequencies in Hz when driven by architectural internal oscillators
  (`HSI` 16 MHz / 8 MHz) or caller-supplied `external_crystal_hz`, while
  keeping external crystal (`HSE` / `HFXOSC`) frequencies `null` when
  `external_crystal_hz` is omitted.
- Reconstruct **GPIO pinmux and alternate-function routing** across STM32
  `MODER`/`OTYPER`/`OSPEEDR`/`PUPDR`/`AFRL`/`AFRH`, STM32F1 `CRL`/`CRH`,
  SiFive `GPIO0` `INPUT_EN`/`OUTPUT_EN`/`PUE`/`IOF_EN`/`IOF_SEL`, and RP2040
  `IO_BANK0` `GPIOx_CTRL`, supporting both direct constant stores and
  read-modify-write (`LDR -> BIC/AND -> ORR -> STR`) bitmask updates.
- Flag **unclocked GPIO ports** (`pin_configured_without_port_clock`) when
  firmware configures pins on a GPIO bank whose enable bit in `RCC_AHB1ENR` or
  `RCC_APB2ENR` was omitted.

## CLI and MCP usage

```bash
rea rewrite-firmware-clock-and-pinmux firmware.bin \
  --architecture arm-thumb \
  --base-address 0x08000000 \
  --target-language both

# Supply a board's external crystal frequency (for example 8 MHz HSE)
rea rewrite-firmware-clock-and-pinmux firmware.bin \
  --architecture arm-thumb \
  --base-address 0x08000000 \
  --external-crystal-hz 8000000 \
  --detail summary \
  --evidence_output clock-pinmux.evidence.json
```

In MCP, call `rewrite_firmware_clock_and_pinmux` with `path`, `architecture`,
and `base_address`, plus optional `target_language`, `scan_offset`,
`external_crystal_hz`, `max_scan_bytes`, `max_items`,
`max_representation_bytes`, `svd_xml`, `max_svd_xml_nodes`,
`max_svd_expanded_chars`, `max_file_bytes`, and `detail` (`"complete"` or
`"summary"`). Retained summaries can be paged with `inspect_analysis_view`
(`kind: "firmware-clock-pinmux"`, collections `clock_domains`, `pin_configs`,
and `anomalies`, or `kind: "evidence-json"`).

## Provenance and limitations

- Internal oscillator frequencies follow architecture manuals
  (`frequency_basis: "internal_oscillator_manual"`); caller-supplied crystals
  use `frequency_basis: "caller_supplied_crystal"`; unspecified external
  crystals keep `frequency_hz: null` (`"unknown_external_crystal"`).
- Alternate-function peripheral signal names (`USART1_TX`, `SPI1_SCK`,
  `UART0_TX`) carry `confidence: "inferred"` when derived from built-in SoC
  pinout tables rather than explicit board schematics.
