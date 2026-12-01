import { byteToHex } from "../../kernel/byteToHex.js";
import { Budget } from "../budget.js";
import { decodeLimit, type ParseFailureError } from "../parseFailure.js";
import { err, ok, type Result } from "../result.js";
import type { BusControllerSpec } from "./firmwareDmaBusCatalog.js";
import type { RawBusRegAccess } from "./firmwareDmaBusDecoders.js";
import {
  formatHexBig,
  sanitizeHalCIdent,
  sanitizeHalRustIdent,
  type ControllerSummaryRow,
  type DmaBusTargetLanguage,
  type DmaChannelDetails,
  type I2cTransferDetails,
  type LiftedDmaOrBusTransfer,
  type SpiTransferDetails,
  type UartTransferDetails,
} from "./firmwareDmaBusTransfers.js";

export interface ControllerTransactionCluster {
  readonly controller: BusControllerSpec;
  readonly subChannel: number;
  readonly accesses: readonly RawBusRegAccess[];
}

/** Group raw controller register accesses into cohesive DMAchannel or bus-transfer clusters. */
export const clusterControllerTransactions = (
  segments: readonly (readonly RawBusRegAccess[])[],
): readonly ControllerTransactionCluster[] => {
  const clusters: ControllerTransactionCluster[] = [];

  const dmaSubChannel = (ctrl: BusControllerSpec, regOff: number): number => {
    if (ctrl.kind !== "dma") return 0;
    if (ctrl.layout === "stm32_dma_stream" && regOff >= 0x10 && regOff < 0xd0) {
      return Math.floor((regOff - 0x10) / 0x18);
    }
    if (
      ctrl.layout === "stm32_dma_channel" &&
      regOff >= 0x08 &&
      regOff < 0xa0
    ) {
      return Math.floor((regOff - 0x08) / 0x14) + 1;
    }
    const rName = ctrl.registersByOffset.get(regOff) ?? "";
    const m = /(\d+)/u.exec(rName);
    return m !== null ? Number.parseInt(m[1]!, 10) : 0;
  };

  for (const seg of segments) {
    const openByKey = new Map<
      string,
      {
        readonly controller: BusControllerSpec;
        readonly subChannel: number;
        readonly list: RawBusRegAccess[];
      }
    >();

    for (const acc of seg) {
      // Ignore standalone status-register polling reads until a controller already has activity or data RX
      if (acc.direction === "read") {
        const rName = (
          acc.controller.registersByOffset.get(acc.regOffset) ?? ""
        ).toUpperCase();
        const isStatusReg =
          rName === "SR" ||
          rName === "ISR" ||
          rName === "FR" ||
          rName === "LISR" ||
          rName === "HISR" ||
          (acc.controller.layout === "stm32_spi" && acc.regOffset === 0x08) ||
          (acc.controller.layout === "stm32_usart_v1" &&
            acc.regOffset === 0x00) ||
          (acc.controller.layout === "stm32_i2c_v2" &&
            acc.regOffset === 0x18) ||
          (acc.controller.layout === "pl011_uart" && acc.regOffset === 0x18);
        if (isStatusReg) continue;
      }

      const sub = dmaSubChannel(acc.controller, acc.regOffset);
      const key = `${acc.controller.name}:${acc.controller.baseAddress.toString(16)}:${String(sub)}`;
      const existing = openByKey.get(key);
      if (existing !== undefined) {
        const prevOff = existing.list[existing.list.length - 1]!.fileOffset;
        if (acc.fileOffset - prevOff > 128) {
          clusters.push({
            controller: existing.controller,
            subChannel: existing.subChannel,
            accesses: existing.list,
          });
          openByKey.set(key, {
            controller: acc.controller,
            subChannel: sub,
            list: [acc],
          });
        } else {
          existing.list.push(acc);
        }
      } else {
        openByKey.set(key, {
          controller: acc.controller,
          subChannel: sub,
          list: [acc],
        });
      }
    }

    for (const item of openByKey.values()) {
      if (item.list.length > 0) {
        clusters.push({
          controller: item.controller,
          subChannel: item.subChannel,
          accesses: item.list,
        });
      }
    }
  }

  clusters.sort(
    (a, b) => a.accesses[0]!.fileOffset - b.accesses[0]!.fileOffset,
  );
  return clusters;
};

const decodeDmaCluster = (
  cluster: ControllerTransactionCluster,
): DmaChannelDetails => {
  const { controller, subChannel, accesses } = cluster;
  let periphAddr: string | null = null;
  let memAddr: string | null = null;
  let count: number | null = null;
  let direction: DmaChannelDetails["direction"] = "unknown";
  let widthBits: 8 | 16 | 32 | null = null;
  let circular: boolean | null = null;
  let pinc: boolean | null = null;
  let minc: boolean | null = null;
  let enabled = false;

  for (const acc of accesses) {
    if (acc.direction !== "write") continue;
    const rName = (
      controller.registersByOffset.get(acc.regOffset) ?? ""
    ).toUpperCase();
    const v = acc.constantValue;

    if (controller.layout === "stm32_dma_stream" && acc.regOffset >= 0x10) {
      const slotRel = (acc.regOffset - 0x10) % 0x18;
      if (slotRel === 0x00 && v !== null) {
        const dirBits = Number((v >> 6n) & 3n);
        direction =
          dirBits === 0
            ? "periph_to_mem"
            : dirBits === 1
              ? "mem_to_periph"
              : dirBits === 2
                ? "mem_to_mem"
                : "unknown";
        circular = ((v >> 8n) & 1n) === 1n;
        pinc = ((v >> 9n) & 1n) === 1n;
        minc = ((v >> 10n) & 1n) === 1n;
        const psize = Number((v >> 11n) & 3n);
        widthBits =
          psize === 0 ? 8 : psize === 1 ? 16 : psize === 2 ? 32 : null;
        if ((v & 1n) === 1n) enabled = true;
      } else if (slotRel === 0x04 && v !== null) {
        count = Number(v & 0xffffn);
      } else if (slotRel === 0x08 && v !== null) {
        periphAddr = formatHexBig(v);
      } else if (slotRel === 0x0c && v !== null) {
        memAddr = formatHexBig(v);
      }
      continue;
    }

    if (controller.layout === "stm32_dma_channel" && acc.regOffset >= 0x08) {
      const slotRel = (acc.regOffset - 0x08) % 0x14;
      if (slotRel === 0x00 && v !== null) {
        const mem2mem = ((v >> 14n) & 1n) === 1n;
        const dirBit = ((v >> 4n) & 1n) === 1n;
        direction = mem2mem
          ? "mem_to_mem"
          : dirBit
            ? "mem_to_periph"
            : "periph_to_mem";
        circular = ((v >> 5n) & 1n) === 1n;
        pinc = ((v >> 6n) & 1n) === 1n;
        minc = ((v >> 7n) & 1n) === 1n;
        const psize = Number((v >> 8n) & 3n);
        widthBits =
          psize === 0 ? 8 : psize === 1 ? 16 : psize === 2 ? 32 : null;
        if ((v & 1n) === 1n) enabled = true;
      } else if (slotRel === 0x04 && v !== null) {
        count = Number(v & 0xffffn);
      } else if (slotRel === 0x08 && v !== null) {
        periphAddr = formatHexBig(v);
      } else if (slotRel === 0x0c && v !== null) {
        memAddr = formatHexBig(v);
      }
      continue;
    }

    if (v !== null) {
      if (rName.includes("PAR") || rName.includes("SAR")) {
        periphAddr = formatHexBig(v);
      } else if (
        rName.includes("M0AR") ||
        rName.includes("MAR") ||
        rName.includes("DAR")
      ) {
        memAddr = formatHexBig(v);
      } else if (
        rName.includes("NDTR") ||
        rName.includes("CNDTR") ||
        rName.includes("CNT") ||
        rName.includes("LEN")
      ) {
        count = Number(v & 0xffff_ffffn);
      } else if (rName.includes("CR") || rName.includes("CTRL")) {
        if ((v & 1n) === 1n) enabled = true;
      }
    }
  }

  return {
    stream_or_channel: subChannel,
    direction,
    peripheral_address: periphAddr,
    memory_address: memAddr,
    transfer_item_count: count,
    data_width_bits: widthBits,
    circular_mode: circular,
    peripheral_increment: pinc,
    memory_increment: minc,
    channel_enabled: enabled,
  };
};

const decodeSpiCluster = (
  cluster: ControllerTransactionCluster,
): SpiTransferDetails => {
  const { controller, accesses } = cluster;
  let cpol: 0 | 1 | null = null;
  let cpha: 0 | 1 | null = null;
  let spiMode: 0 | 1 | 2 | 3 | null = null;
  let frameBits: 8 | 16 | null = null;
  let prescaler: number | null = null;
  const txWords: string[] = [];
  let rxObserved = false;

  for (const acc of accesses) {
    const rName = (
      controller.registersByOffset.get(acc.regOffset) ?? ""
    ).toUpperCase();
    const v = acc.constantValue;

    const isCr1 =
      rName === "CR1" ||
      (controller.layout === "stm32_spi" && acc.regOffset === 0x00);
    const isSckMode =
      rName === "SCKMODE" ||
      (controller.layout === "sifive_spi" && acc.regOffset === 0x04);
    const isDr =
      rName === "DR" ||
      rName === "TXDATA" ||
      rName === "RXDATA" ||
      (controller.layout === "stm32_spi" && acc.regOffset === 0x0c) ||
      (controller.layout === "sifive_spi" &&
        (acc.regOffset === 0x48 || acc.regOffset === 0x4c));

    if (acc.direction === "write" && isCr1 && v !== null) {
      cpha = (v & 1n) === 1n ? 1 : 0;
      cpol = ((v >> 1n) & 1n) === 1n ? 1 : 0;
      spiMode = ((cpol << 1) | cpha) as 0 | 1 | 2 | 3;
      frameBits = ((v >> 11n) & 1n) === 1n ? 16 : 8;
      const br = Number((v >> 3n) & 7n);
      prescaler = 1 << (br + 1);
    } else if (acc.direction === "write" && isSckMode && v !== null) {
      cpha = (v & 1n) === 1n ? 1 : 0;
      cpol = ((v >> 1n) & 1n) === 1n ? 1 : 0;
      spiMode = ((cpol << 1) | cpha) as 0 | 1 | 2 | 3;
    } else if (isDr) {
      if (acc.direction === "write") {
        txWords.push(v !== null ? formatHexBig(v & 0xffffn) : "tx_word");
      } else {
        rxObserved = true;
      }
    }
  }

  return {
    spi_mode: spiMode,
    cpol,
    cpha,
    frame_bits: frameBits,
    baud_prescaler_div: prescaler,
    tx_words: txWords,
    rx_observed: rxObserved,
  };
};

const decodeI2cCluster = (
  cluster: ControllerTransactionCluster,
): I2cTransferDetails => {
  const { controller, accesses } = cluster;
  let addr7: string | null = null;
  let sawWriteDir = false;
  let sawReadDir = false;
  let nbytes: number | null = null;
  let autoStop: boolean | null = null;
  const txBytes: string[] = [];
  let rxObserved = false;

  for (const acc of accesses) {
    const rName = (
      controller.registersByOffset.get(acc.regOffset) ?? ""
    ).toUpperCase();
    const v = acc.constantValue;

    const isCr2V2 =
      (controller.layout === "stm32_i2c_v2" && acc.regOffset === 0x04) ||
      (rName === "CR2" && controller.layout === "stm32_i2c_v2");
    const isTxdr =
      rName === "TXDR" ||
      (controller.layout === "stm32_i2c_v2" && acc.regOffset === 0x28);
    const isRxdr =
      rName === "RXDR" ||
      (controller.layout === "stm32_i2c_v2" && acc.regOffset === 0x24);
    const isLegacyDr =
      rName === "DR" ||
      (controller.layout === "stm32_i2c_v1" && acc.regOffset === 0x10);

    if (acc.direction === "write" && isCr2V2 && v !== null) {
      const sadd7 = Number((v >> 1n) & 0x7fn);
      addr7 = `0x${byteToHex(sadd7)}`;
      const isRead = ((v >> 10n) & 1n) === 1n;
      if (isRead) sawReadDir = true;
      else sawWriteDir = true;
      nbytes = Number((v >> 16n) & 0xffn);
      autoStop = ((v >> 25n) & 1n) === 1n;
    } else if (acc.direction === "write" && isTxdr) {
      txBytes.push(
        v !== null ? `0x${byteToHex(Number(v & 0xffn))}` : "tx_byte",
      );
      sawWriteDir = true;
    } else if (acc.direction === "read" && isRxdr) {
      rxObserved = true;
      sawReadDir = true;
    } else if (isLegacyDr) {
      if (acc.direction === "write") {
        if (addr7 === null && v !== null) {
          const a = Number((v >> 1n) & 0x7fn);
          addr7 = `0x${byteToHex(a)}`;
          if ((v & 1n) === 1n) sawReadDir = true;
          else sawWriteDir = true;
        } else {
          txBytes.push(
            v !== null ? `0x${byteToHex(Number(v & 0xffn))}` : "tx_byte",
          );
          sawWriteDir = true;
        }
      } else {
        rxObserved = true;
        sawReadDir = true;
      }
    }
  }

  const direction: I2cTransferDetails["direction"] =
    sawWriteDir && sawReadDir
      ? "write_read"
      : sawWriteDir
        ? "write"
        : sawReadDir
          ? "read"
          : "configure_only";

  return {
    target_address_7bit: addr7,
    direction,
    transfer_byte_count: nbytes ?? (txBytes.length > 0 ? txBytes.length : null),
    auto_stop: autoStop,
    tx_bytes: txBytes,
    rx_observed: rxObserved,
  };
};

const decodeUartCluster = (
  cluster: ControllerTransactionCluster,
): UartTransferDetails => {
  const { controller, accesses } = cluster;
  let baudDiv: string | null = null;
  const txBytes: string[] = [];
  const asciiChars: string[] = [];
  let allPrintable = true;
  let rxObserved = false;

  for (const acc of accesses) {
    const rName = (
      controller.registersByOffset.get(acc.regOffset) ?? ""
    ).toUpperCase();
    const v = acc.constantValue;

    const isBrr =
      rName === "BRR" ||
      rName === "DIV" ||
      rName === "IBRD" ||
      (controller.layout === "stm32_usart_v1" && acc.regOffset === 0x08) ||
      (controller.layout === "stm32_usart_v2" && acc.regOffset === 0x0c) ||
      (controller.layout === "sifive_uart" && acc.regOffset === 0x18) ||
      (controller.layout === "pl011_uart" && acc.regOffset === 0x24);

    const isTxData =
      rName === "DR" ||
      rName === "TDR" ||
      rName === "TXDATA" ||
      rName === "THR" ||
      (controller.layout === "stm32_usart_v1" && acc.regOffset === 0x04) ||
      (controller.layout === "stm32_usart_v2" && acc.regOffset === 0x28) ||
      (controller.layout === "sifive_uart" && acc.regOffset === 0x00) ||
      (controller.layout === "pl011_uart" && acc.regOffset === 0x00) ||
      (controller.layout === "ns16550_uart" && acc.regOffset === 0x00);

    const isRxData =
      rName === "DR" ||
      rName === "RDR" ||
      rName === "RXDATA" ||
      rName === "RBR" ||
      (controller.layout === "stm32_usart_v1" && acc.regOffset === 0x04) ||
      (controller.layout === "stm32_usart_v2" && acc.regOffset === 0x24) ||
      (controller.layout === "sifive_uart" && acc.regOffset === 0x04) ||
      (controller.layout === "pl011_uart" && acc.regOffset === 0x00) ||
      (controller.layout === "ns16550_uart" && acc.regOffset === 0x00);

    if (acc.direction === "write" && isBrr && v !== null) {
      baudDiv = formatHexBig(v);
    } else if (acc.direction === "write" && isTxData) {
      if (v !== null) {
        const b = Number(v & 0xffn);
        txBytes.push(`0x${byteToHex(b)}`);
        if (b >= 0x20 && b <= 0x7e) asciiChars.push(String.fromCharCode(b));
        else if (b === 0x0a) asciiChars.push("\\n");
        else if (b === 0x0d) asciiChars.push("\\r");
        else allPrintable = false;
      } else {
        txBytes.push("tx_byte");
        allPrintable = false;
      }
    } else if (acc.direction === "read" && isRxData) {
      rxObserved = true;
    }
  }

  const direction: UartTransferDetails["direction"] =
    txBytes.length > 0 && rxObserved
      ? "tx_rx"
      : txBytes.length > 0
        ? "tx"
        : rxObserved
          ? "rx"
          : "configure_only";

  return {
    baud_divisor_raw: baudDiv,
    direction,
    tx_bytes: txBytes,
    tx_ascii_preview:
      txBytes.length > 0 && allPrintable && asciiChars.length > 0
        ? asciiChars.join("")
        : null,
    rx_observed: rxObserved,
  };
};

export interface SynthesizedDmaBusBundle {
  readonly controllers: readonly ControllerSummaryRow[];
  readonly transfers: readonly LiftedDmaOrBusTransfer[];
  readonly c11HalHeader: string | null;
  readonly rustEmbeddedHalModule: string | null;
  readonly matchedSvdControllers: number;
}

/** Synthesize C11 HAL and Embedded Rust `embedded-hal` code from clustered DMA and bus transfers. */
export const synthesizeDmaAndBusHalSources = (options: {
  readonly clusters: readonly ControllerTransactionCluster[];
  readonly targetLanguage: DmaBusTargetLanguage;
  readonly maxRepresentationBytes: number;
}): Result<SynthesizedDmaBusBundle, ParseFailureError<"limit">> => {
  const { clusters, targetLanguage, maxRepresentationBytes } = options;
  const emitC11 = targetLanguage === "c11" || targetLanguage === "both";
  const emitRust = targetLanguage === "rust" || targetLanguage === "both";

  const budget = new Budget(maxRepresentationBytes);
  const charge = (bytes: number): ParseFailureError<"limit"> | null => {
    if (!budget.tryCharge(bytes)) {
      return decodeLimit(
        "firmware-dma-bus-transfers",
        `Synthesized C11 HAL and Rust embedded-hal code exceeded max_representation_bytes (${String(maxRepresentationBytes)}).`,
        {
          name: "max_representation_bytes",
          maximum: maxRepresentationBytes,
        },
      );
    }
    return null;
  };

  const controllerTallies = new Map<
    string,
    {
      readonly spec: BusControllerSpec;
      count: number;
    }
  >();
  const matchedSvdNames = new Set<string>();
  const transfers: LiftedDmaOrBusTransfer[] = [];

  const c11Chunks: string[] = [
    "#pragma once",
    "#include <stdbool.h>",
    "#include <stddef.h>",
    "#include <stdint.h>",
    "",
    "typedef enum { REA_DMA_P2M = 0, REA_DMA_M2P = 1, REA_DMA_M2M = 2, REA_DMA_UNKNOWN = 3 } rea_dma_dir_t;",
    "typedef struct {",
    "    uintptr_t controller_base;",
    "    uint32_t stream_or_channel;",
    "    rea_dma_dir_t direction;",
    "    uintptr_t peripheral_addr;",
    "    uintptr_t memory_addr;",
    "    uint32_t item_count;",
    "    uint8_t data_width_bits;",
    "    bool circular;",
    "} rea_dma_transfer_config_t;",
    "",
    "void rea_dma_configure_and_start(const rea_dma_transfer_config_t *cfg);",
    "void rea_spi_configure(uintptr_t spi_base, uint8_t mode, uint8_t frame_bits);",
    "void rea_spi_transfer(uintptr_t spi_base, const uint8_t *tx, uint8_t *rx, size_t len);",
    "void rea_i2c_master_write(uintptr_t i2c_base, uint8_t addr7, const uint8_t *tx, size_t len);",
    "void rea_i2c_master_read(uintptr_t i2c_base, uint8_t addr7, uint8_t *rx, size_t len);",
    "void rea_uart_write_bytes(uintptr_t uart_base, const uint8_t *tx, size_t len);",
    "",
    "static inline void rea_replayed_dma_and_bus_transfers(void) {",
  ];

  const rustChunks: string[] = [
    "#![no_std]",
    "#![allow(dead_code, unused_variables)]",
    "",
    "use embedded_hal::i2c::I2c;",
    "use embedded_hal::spi::{Mode, Phase, Polarity, SpiBus};",
    "",
    "#[derive(Clone, Copy, Debug)]",
    "pub enum DmaDirection { PeriphToMem, MemToPeriph, MemToMem, Unknown }",
    "",
    "#[derive(Clone, Copy, Debug)]",
    "pub struct DmaTransferConfig {",
    "    pub controller_base: usize,",
    "    pub stream_or_channel: u32,",
    "    pub direction: DmaDirection,",
    "    pub peripheral_addr: usize,",
    "    pub memory_addr: usize,",
    "    pub item_count: u32,",
    "    pub data_width_bits: u8,",
    "    pub circular: bool,",
    "}",
    "",
    "pub unsafe fn start_dma_transfer(_cfg: &DmaTransferConfig) {}",
    "",
    "pub fn replay_bus_transactions<S: SpiBus<u8>, I: I2c>(",
    "    spi: &mut S,",
    "    i2c: &mut I,",
    "    mut uart_tx: impl FnMut(&[u8]),",
    ") -> Result<(), ()> {",
  ];

  for (let i = 0; i < clusters.length; i += 1) {
    const cl = clusters[i]!;
    const ctrl = cl.controller;
    const ctrlKey = `${ctrl.name}:${ctrl.baseAddress.toString(16)}`;
    const existingCtrl = controllerTallies.get(ctrlKey);
    if (existingCtrl === undefined) {
      controllerTallies.set(ctrlKey, { spec: ctrl, count: 1 });
    } else {
      existingCtrl.count += 1;
    }
    if (ctrl.basis === "explicit_svd") matchedSvdNames.add(ctrl.name);

    const first = cl.accesses[0]!;
    const last = cl.accesses[cl.accesses.length - 1]!;
    let writes = 0;
    let reads = 0;
    for (const a of cl.accesses) {
      if (a.direction === "write") writes += 1;
      else reads += 1;
    }

    const cIdent = sanitizeHalCIdent(ctrl.name, `CTRL_${String(i)}`);
    const rIdent = sanitizeHalRustIdent(ctrl.name, `ctrl_${String(i)}`);
    const baseHex = formatHexBig(ctrl.baseAddress);

    let kind: LiftedDmaOrBusTransfer["kind"];
    let confidence: LiftedDmaOrBusTransfer["confidence"] =
      ctrl.basis === "explicit_svd" ? "derived" : "inferred";
    let summary: string;
    let dma: DmaChannelDetails | null = null;
    let spi: SpiTransferDetails | null = null;
    let i2c: I2cTransferDetails | null = null;
    let uart: UartTransferDetails | null = null;
    let cSnippet: string | null = null;
    let rSnippet: string | null = null;

    if (ctrl.kind === "dma") {
      kind = "dma_channel_transfer";
      dma = decodeDmaCluster(cl);
      if (dma.peripheral_address !== null && dma.memory_address !== null) {
        confidence = "observed";
      }
      const cDir =
        dma.direction === "periph_to_mem"
          ? "REA_DMA_P2M"
          : dma.direction === "mem_to_periph"
            ? "REA_DMA_M2P"
            : dma.direction === "mem_to_mem"
              ? "REA_DMA_M2M"
              : "REA_DMA_UNKNOWN";
      const rDir =
        dma.direction === "periph_to_mem"
          ? "DmaDirection::PeriphToMem"
          : dma.direction === "mem_to_periph"
            ? "DmaDirection::MemToPeriph"
            : dma.direction === "mem_to_mem"
              ? "DmaDirection::MemToMem"
              : "DmaDirection::Unknown";
      summary = `${cIdent} stream/ch ${String(dma.stream_or_channel)} (${dma.direction}): periph=${dma.peripheral_address ?? "dynamic"}, mem=${dma.memory_address ?? "dynamic"}, count=${String(dma.transfer_item_count ?? 0)}`;
      if (emitC11) {
        cSnippet = `rea_dma_configure_and_start(&(const rea_dma_transfer_config_t){ .controller_base = ${baseHex}u, .stream_or_channel = ${String(dma.stream_or_channel)}u, .direction = ${cDir}, .peripheral_addr = ${dma.peripheral_address ?? "0x0"}u, .memory_addr = ${dma.memory_address ?? "0x0"}u, .item_count = ${String(dma.transfer_item_count ?? 0)}u, .data_width_bits = ${String(dma.data_width_bits ?? 8)}u, .circular = ${String(dma.circular_mode ?? false)} });`;
      }
      if (emitRust) {
        rSnippet = `unsafe { start_dma_transfer(&DmaTransferConfig { controller_base: ${baseHex}, stream_or_channel: ${String(dma.stream_or_channel)}, direction: ${rDir}, peripheral_addr: ${dma.peripheral_address ?? "0x0"}, memory_addr: ${dma.memory_address ?? "0x0"}, item_count: ${String(dma.transfer_item_count ?? 0)}, data_width_bits: ${String(dma.data_width_bits ?? 8)}, circular: ${String(dma.circular_mode ?? false)} }); }`;
      }
    } else if (ctrl.kind === "spi") {
      kind = "spi_bus_transfer";
      spi = decodeSpiCluster(cl);
      const constTx = spi.tx_words.filter((w) => w.startsWith("0x"));
      summary = `${cIdent} SPI transfer (mode=${spi.spi_mode !== null ? String(spi.spi_mode) : "?"}, ${String(spi.tx_words.length)} TX frame(s), rx=${String(spi.rx_observed)})`;
      if (emitC11) {
        const cfgPart =
          spi.spi_mode !== null
            ? `rea_spi_configure(${baseHex}u, ${String(spi.spi_mode)}u, ${String(spi.frame_bits ?? 8)}u); `
            : "";
        const txArr =
          constTx.length > 0
            ? `(const uint8_t[]){ ${constTx.join(", ")} }`
            : "spi_tx_buf";
        const txLen =
          constTx.length > 0
            ? constTx.length
            : Math.max(spi.tx_words.length, 1);
        cSnippet = `${cfgPart}rea_spi_transfer(${baseHex}u, ${txArr}, ${spi.rx_observed ? "spi_rx_buf" : "NULL"}, ${String(txLen)}u);`;
      }
      if (emitRust) {
        const modeComment =
          spi.spi_mode !== null
            ? `/* ${rIdent} Mode ${String(spi.spi_mode)} (CPOL=${String(spi.cpol)}, CPHA=${String(spi.cpha)}) */ `
            : "";
        const sliceLit =
          constTx.length > 0 ? `&[${constTx.join(", ")}]` : "&[0x00]";
        rSnippet = spi.rx_observed
          ? `${modeComment}{ let mut buf = ${sliceLit.replace(/^&/u, "")}; spi.transfer_in_place(&mut buf).map_err(|_| ())?; }`
          : `${modeComment}spi.write(${sliceLit}).map_err(|_| ())?;`;
      }
    } else if (ctrl.kind === "i2c") {
      kind = "i2c_bus_transfer";
      i2c = decodeI2cCluster(cl);
      const addrExpr = i2c.target_address_7bit ?? "0x00";
      const constBytes = i2c.tx_bytes.filter((b) => b.startsWith("0x"));
      summary = `${cIdent} I2C ${i2c.direction} @ 7-bit ${addrExpr} (${String(i2c.transfer_byte_count ?? i2c.tx_bytes.length)} byte(s))`;
      if (emitC11) {
        if (i2c.direction === "read") {
          cSnippet = `rea_i2c_master_read(${baseHex}u, ${addrExpr}u, i2c_rx_buf, ${String(i2c.transfer_byte_count ?? 1)}u);`;
        } else {
          const arr =
            constBytes.length > 0
              ? `(const uint8_t[]){ ${constBytes.join(", ")} }`
              : "i2c_tx_buf";
          cSnippet = `rea_i2c_master_write(${baseHex}u, ${addrExpr}u, ${arr}, ${String(constBytes.length || i2c.transfer_byte_count || 1)}u);`;
        }
      }
      if (emitRust) {
        if (i2c.direction === "read") {
          rSnippet = `{ let mut rx = [0u8; ${String(Math.max(i2c.transfer_byte_count ?? 1, 1))}]; i2c.read(${addrExpr}, &mut rx).map_err(|_| ())?; }`;
        } else if (i2c.direction === "write_read") {
          const wr =
            constBytes.length > 0 ? `&[${constBytes.join(", ")}]` : "&[0x00]";
          rSnippet = `{ let mut rx = [0u8; 1]; i2c.write_read(${addrExpr}, ${wr}, &mut rx).map_err(|_| ())?; }`;
        } else {
          const wr =
            constBytes.length > 0 ? `&[${constBytes.join(", ")}]` : "&[]";
          rSnippet = `i2c.write(${addrExpr}, ${wr}).map_err(|_| ())?;`;
        }
      }
    } else {
      kind = "uart_serial_transfer";
      uart = decodeUartCluster(cl);
      const constBytes = uart.tx_bytes.filter((b) => b.startsWith("0x"));
      summary = `${cIdent} UART ${uart.direction}${uart.tx_ascii_preview !== null ? ` ("${uart.tx_ascii_preview}")` : ""} (${String(uart.tx_bytes.length)} TX byte(s))`;
      if (emitC11) {
        const arr =
          constBytes.length > 0
            ? `(const uint8_t[]){ ${constBytes.join(", ")} }`
            : "uart_tx_buf";
        cSnippet = `rea_uart_write_bytes(${baseHex}u, ${arr}, ${String(Math.max(constBytes.length, 1))}u);`;
      }
      if (emitRust) {
        const arg =
          uart.tx_ascii_preview !== null &&
          !uart.tx_ascii_preview.includes('"') &&
          !uart.tx_ascii_preview.includes("\\")
            ? `b"${uart.tx_ascii_preview}"`
            : constBytes.length > 0
              ? `&[${constBytes.join(", ")}]`
              : "&[]";
        rSnippet = `uart_tx(${arg}); // ${rIdent}`;
      }
    }

    const startAddrHex = formatHexBig(first.insnAddress);
    if (emitC11 && cSnippet !== null) {
      c11Chunks.push(
        `    /* @ ${startAddrHex}: ${summary} */`,
        `    ${cSnippet}`,
      );
    }
    if (emitRust && rSnippet !== null) {
      rustChunks.push(
        `    // @ ${startAddrHex}: ${summary}`,
        `    ${rSnippet}`,
      );
    }

    const cost =
      (cSnippet?.length ?? 0) + (rSnippet?.length ?? 0) + summary.length + 192;
    const lim = charge(cost);
    if (lim !== null) return err(lim);

    transfers.push({
      transfer_index: i,
      kind,
      confidence,
      attribution_basis: ctrl.basis,
      controller_name: cIdent,
      controller_base_address: baseHex,
      start_file_offset: first.fileOffset,
      end_file_offset: last.endFileOffset,
      start_address: startAddrHex,
      observed_register_writes: writes,
      observed_register_reads: reads,
      summary,
      dma,
      spi,
      i2c,
      uart,
      c11_hal_snippet: cSnippet,
      rust_embedded_hal_snippet: rSnippet,
    });
  }

  c11Chunks.push("}");
  rustChunks.push("    Ok(())", "}");

  const c11HalHeader = emitC11 ? c11Chunks.join("\n") : null;
  const rustEmbeddedHalModule = emitRust ? rustChunks.join("\n") : null;
  const finalLim = charge(
    (c11HalHeader?.length ?? 0) + (rustEmbeddedHalModule?.length ?? 0),
  );
  if (finalLim !== null) return err(finalLim);

  const controllers: ControllerSummaryRow[] = [...controllerTallies.values()]
    .map((entry) => ({
      controller_name: sanitizeHalCIdent(entry.spec.name, "CTRL"),
      controller_kind: entry.spec.kind,
      base_address: formatHexBig(entry.spec.baseAddress),
      attribution_basis: entry.spec.basis,
      transfer_count: entry.count,
    }))
    .sort((a, b) => a.controller_name.localeCompare(b.controller_name));

  return ok({
    controllers,
    transfers,
    c11HalHeader,
    rustEmbeddedHalModule,
    matchedSvdControllers: matchedSvdNames.size,
  });
};
