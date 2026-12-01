# Bare-metal DMA and SPI/I2C/UART bus transfers

`rewrite_firmware_dma_and_bus_transfers` (`rea rewrite-firmware-dma-and-bus-transfers`)
lifts bare-metal DMA stream/channel descriptor setups and SPI, I2C, and
UART/USART peripheral bus transactions directly from a local firmware binary or
driver slice (`arm-thumb`, `arm-a32`, `arm64`, `riscv32`, `riscv64`) into C11
HAL configuration/transfer calls (`c11_hal_source`) and `#![no_std]` Embedded
Rust `embedded-hal` 1.0 traits (`rust_embedded_hal_source`) without opening an
analysis session or executing target code.

## When to use it

Decompiled microcontroller drivers often scatter a single peripheral transfer
across literal-pool pointer loads, control-register bitmasks, data-register byte
writes, and status-register TXE/RXNE/BSY polling loops. Use
`rewrite_firmware_dma_and_bus_transfers` to:

- Reconstruct **DMA stream and channel descriptor setups** (`dma_stream_setup`)
  on STM32F4/F7/H7 stream layouts (`SxCR`, `SxNDTR`, `SxPAR`, `SxM0AR`) and
  STM32F1/G4/L4 / GD32 channel layouts (`CCRx`, `CNDTRx`, `CPARx`, `CMARx`),
  recovering transfer direction (`periph_to_mem`, `mem_to_periph`,
  `mem_to_mem`), peripheral and memory addresses, `NDTR` item counts, peripheral
  and memory data widths (`8`, `16`, or `32` bits), increment flags, circular
  mode, and enable state.
- Lift **SPI bus configuration and frame transfers** (`spi_config`,
  `spi_transfer`) across STM32 `SPI1..3` and SiFive FE310 `QSPI0..2`, recovering
  SPI Mode `0..3` (`CPOL`/`CPHA`), `8`- or `16`-bit frame width, master/slave
  role, transmitted frame sequences, RX reads, and status-flag waits.
- Recover **I2C 7-bit target transactions** (`i2c_transaction`) across STM32F1/F4
  `I2C1..3` (`DR` address byte `(addr << 1) | rw`) and STM32F0/G4/L4/H7 `CR2`
  (`SADD` + `RD_WRN` + `NBYTES` + `START`/`STOP` + `TXDR`/`RXDR`), distinguishing
  `write` and `read` directions, target 7-bit addresses, expected byte counts,
  and immediate payload bytes.
- Coalesce **UART/USART configuration and byte/ASCII transmissions**
  (`uart_config`, `uart_transmit`) across STM32 `USART1..3`, Arm PrimeCell PL011
  UART, SiFive UART0/1, and NS16550A/DW-APB UART, grouping consecutive TX writes
  into byte arrays and printable ASCII previews alongside baud-rate divisor
  observations.
- Bind peripheral base addresses and register offsets to caller-supplied
  CMSIS-SVD XML (`svd_xml`) within `max_svd_xml_nodes` and
  `max_svd_expanded_chars` before falling back to built-in STM32, PL011, SiFive,
  and NS16550A peripheral profiles.

## CLI and MCP usage

```bash
rea rewrite-firmware-dma-and-bus-transfers firmware.bin \
  --architecture arm-thumb \
  --base-address 0x08000000 \
  --target-language both \
  --scan-offset 0 \
  --max-scan-bytes 65536

# Emit a bounded summary receipt while saving complete Evidence to a bundle
rea rewrite-firmware-dma-and-bus-transfers firmware.bin \
  --architecture arm-thumb \
  --base-address 0x08000000 \
  --detail summary \
  --evidence_output dma-bus.evidence.json
```

In MCP, call `rewrite_firmware_dma_and_bus_transfers` with `path`,
`architecture`, and `base_address`, plus optional `target_language` (`"c11"`,
`"rust"`, or `"both"`), `scan_offset`, `max_scan_bytes`, `max_transfers`,
`max_representation_bytes`, `svd_xml`, `max_svd_xml_nodes`,
`max_svd_expanded_chars`, `max_file_bytes`, and `detail` (`"complete"` or
`"summary"`). When `detail: "summary"` is selected (or when omitted `detail`
exceeds the agent response budget), complete Evidence is retained and discovered
controllers, lifted transfers, and anomalies can be paged with
`inspect_analysis_view` (`kind: "firmware-dma-bus-transfers"`, collections
`controllers`, `transfers`, and `anomalies`, or `kind: "evidence-json"`).

## Provenance and limitations

- Decoded instruction encodings, literal-pool words, and raw register offsets
  are observations; constant propagation across straight-line register writes is
  derived within each basic block and flushed on control-flow boundaries;
  coalesced bus transactions and HAL calls carry `evidence_kind: "inferred"`.
- Controllers matched via `svd_xml` carry `binding_basis: "explicit_svd"`;
  built-in STM32, PL011, SiFive FE310, and NS16550A peripheral profiles carry
  `binding_basis: "architecture_catalog"` and should be confirmed against the
  board's datasheet or SVD when another SoC reuses the `0x4000_0000` or
  `0x1001_0000` peripheral window.
- Dynamic runtime RAM buffer contents, interrupt-driven ring buffers, external
  pin-muxing, and peripheral input clock frequencies (`PCLK` / `tlclk` needed to
  convert raw baud divisors into exact Hz) remain unobserved unless written as
  immediate constants in the scanned instruction stream.
- Synthesized C11 HAL and `#![no_std]` Rust `embedded-hal` 1.0 sources are
  bounded before string allocation by `max_representation_bytes` and represent
  semantic reconstructions for driver understanding and porting rather than
  drop-in vendor SDK projects.
