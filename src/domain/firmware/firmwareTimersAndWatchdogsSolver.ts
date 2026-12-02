import { byteToHex } from "../../kernel/byteToHex.js";
import { decodeLimit, type ParseFailureError } from "../parseFailure.js";
import { err, ok, type Result } from "../result.js";
import {
  FIRMWARE_TIMERS_AND_WATCHDOGS_FORMAT,
  type FirmwareInterruptChannel,
  type FirmwareTimerRecord,
  type FirmwareTimerWatchdogAnomaly,
  type FirmwareWatchdogRecord,
  type TimersAndWatchdogsArchitecture,
  type TimersAndWatchdogsTargetLanguage,
} from "./firmwareTimersAndWatchdogs.js";
import type { ParsedSvdTimerWatchdogCatalog } from "./firmwareTimersAndWatchdogsCatalog.js";
import type { TimerWatchdogWriteEvent } from "./firmwareTimersAndWatchdogsDecoders.js";

export interface SolvedTimersAndWatchdogs {
  readonly timers: readonly FirmwareTimerRecord[];
  readonly interruptChannels: readonly FirmwareInterruptChannel[];
  readonly watchdogs: readonly FirmwareWatchdogRecord[];
  readonly anomalies: readonly FirmwareTimerWatchdogAnomaly[];
  readonly matchedIrqCount: number;
  readonly matchedWatchdogPeripherals: readonly string[];
  readonly c11Source: string | null;
  readonly rustSource: string | null;
}

const fmtHex32 = (val: number): string =>
  `0x${(val >>> 0).toString(16).padStart(8, "0")}`;

const fmtHexAddr = (addr: bigint, is64Bit: boolean): string =>
  `0x${addr.toString(16).padStart(is64Bit ? 16 : 8, "0")}`;

const sanitizeIdent = (raw: string): string => {
  const cleaned = raw.replace(/[^A-Za-z0-9_]/gu, "_");
  return /^[0-9]/u.test(cleaned) ? `_${cleaned}` : cleaned;
};

const pushUniqueAddr = (list: string[], addr: string): void => {
  if (!list.includes(addr)) list.push(addr);
};

export const solveFirmwareTimersAndWatchdogs = (options: {
  readonly architecture: TimersAndWatchdogsArchitecture;
  readonly targetLanguage: TimersAndWatchdogsTargetLanguage;
  readonly events: readonly TimerWatchdogWriteEvent[];
  readonly clintBase: bigint;
  readonly plicBase: bigint;
  readonly coreClockHz: number | undefined;
  readonly watchdogClockHz: number | undefined;
  readonly svdCatalog: ParsedSvdTimerWatchdogCatalog | null;
  readonly maxItems: number;
  readonly maxRepresentationBytes: number;
}): Result<SolvedTimersAndWatchdogs, ParseFailureError<"limit">> => {
  const {
    architecture,
    targetLanguage,
    events,
    clintBase,
    plicBase,
    coreClockHz,
    watchdogClockHz,
    svdCatalog,
    maxItems,
    maxRepresentationBytes,
  } = options;
  const is64Bit = architecture === "riscv64";
  const isRiscv = architecture === "riscv32" || architecture === "riscv64";

  const timers: FirmwareTimerRecord[] = [];
  const interruptChannels: FirmwareInterruptChannel[] = [];
  const watchdogs: FirmwareWatchdogRecord[] = [];
  const anomalies: FirmwareTimerWatchdogAnomaly[] = [];

  let totalItems = 0;
  const chargeItem = (): Result<void, ParseFailureError<"limit">> => {
    totalItems += 1;
    if (totalItems > maxItems) {
      return err(
        decodeLimit(
          FIRMWARE_TIMERS_AND_WATCHDOGS_FORMAT,
          `Reconstructed timer, interrupt, watchdog, and anomaly count exceeded max_items (${String(maxItems)}).`,
          { name: "max_items", maximum: maxItems },
        ),
      );
    }
    return ok(undefined);
  };

  // --- 1. ARM SysTick state ---
  let systickSeen = false;
  let systickCsr: number | null = null;
  let systickRvr: number | null = null;
  let systickCvrClearedBeforeEnable = false;
  let systickCvrWritten = false;
  const systickAddrs: string[] = [];

  // --- 2. ARM AIRCR & NVIC state ---
  let aircrPriGroup: number | null = null;
  const aircrAddrs: string[] = [];
  interface NvicIrqState {
    enabled: boolean;
    priority: number | null;
    addrs: string[];
  }
  const nvicIrqs = new Map<number, NvicIrqState>();
  const ensureNvic = (irq: number): NvicIrqState => {
    let s = nvicIrqs.get(irq);
    if (s === undefined) {
      s = { enabled: false, priority: null, addrs: [] };
      nvicIrqs.set(irq, s);
    }
    return s;
  };

  // --- 3. RISC-V CLINT, CSR, & PLIC state ---
  let clintSeen = false;
  let mtimecmpLo: bigint | null = null;
  let mtimecmpHi: bigint | null = null;
  let mtimecmp64: bigint | null = null;
  let rv32SawAllOnesGuard = false;
  let rv32WroteLoBeforeGuard = false;
  let rv32LoWriteAddr: string | null = null;
  const clintAddrs: string[] = [];

  let mieBits = 0n;
  let mieSeen = false;
  const mieAddrs: string[] = [];
  let mstatusMie = false;

  interface PlicIrqState {
    enabled: boolean;
    priority: number | null;
    explicitZeroPriority: boolean;
    addrs: string[];
  }
  const plicIrqs = new Map<number, PlicIrqState>();
  let plicThreshold: number | null = null;
  const ensurePlic = (irq: number): PlicIrqState => {
    let s = plicIrqs.get(irq);
    if (s === undefined) {
      s = {
        enabled: false,
        priority: null,
        explicitZeroPriority: false,
        addrs: [],
      };
      plicIrqs.set(irq, s);
    }
    return s;
  };

  // --- 4. Watchdog state per peripheral ---
  interface WatchdogState {
    readonly name: string;
    readonly base: bigint;
    unlocked: boolean;
    unlockedBeforeConfig: boolean;
    configWritten: boolean;
    started: boolean;
    kickCount: number;
    prescalerDivider: number | null;
    reloadValue: number | null;
    windowValue: number | null;
    addrs: string[];
  }
  const watchdogMap = new Map<string, WatchdogState>();

  for (const ev of events) {
    const insnHex = fmtHexAddr(ev.insnAddress, is64Bit);

    if (ev.kind === "arm_systick") {
      systickSeen = true;
      pushUniqueAddr(systickAddrs, insnHex);
      if (ev.offset === 0x04 && ev.value !== null) {
        if (ev.value > 0x00ff_ffff) {
          const c = chargeItem();
          if (!c.ok) return c;
          anomalies.push({
            kind: "systick_rvr_exceeds_24bit",
            severity: "medium",
            subject: "SYST_RVR",
            instruction_address: insnHex,
            detail: `Write ${fmtHex32(ev.value)} to SYST_RVR (0xe000e014) sets bits above the 24-bit reload counter mask 0x00ffffff.`,
          });
        }
        systickRvr = ev.value & 0x00ff_ffff;
      } else if (ev.offset === 0x08) {
        systickCvrWritten = true;
      } else if (ev.offset === 0x00 && ev.value !== null) {
        const enabling = (ev.value & 0x1) !== 0;
        if (enabling) {
          if (systickCvrWritten) {
            systickCvrClearedBeforeEnable = true;
          } else {
            const c = chargeItem();
            if (!c.ok) return c;
            anomalies.push({
              kind: "systick_enabled_without_cvr_clear",
              severity: "low",
              subject: "SYST_CSR",
              instruction_address: insnHex,
              detail:
                "SYST_CSR.ENABLE was asserted without a preceding write to SYST_CVR (0xe000e018), leaving initial counter phase indeterminate.",
            });
          }
          if (systickRvr === 0) {
            const c = chargeItem();
            if (!c.ok) return c;
            anomalies.push({
              kind: "systick_rvr_zero_disables_ticks",
              severity: "high",
              subject: "SYST_RVR",
              instruction_address: insnHex,
              detail:
                "SYST_CSR.ENABLE was set while SYST_RVR is 0; ARMv7-M SysTick never wraps or fires interrupts when RELOAD == 0.",
            });
          }
        }
        systickCsr = ev.value;
      }
    } else if (ev.kind === "arm_aircr") {
      if (ev.value !== null) {
        const vectKey = (ev.value >>> 16) & 0xffff;
        if (vectKey !== 0x05fa) {
          const c = chargeItem();
          if (!c.ok) return c;
          anomalies.push({
            kind: "aircr_invalid_vectkey",
            severity: "high",
            subject: "SCB->AIRCR",
            instruction_address: insnHex,
            detail: `Write ${fmtHex32(ev.value)} to SCB->AIRCR (0xe000ed0c) carries VECTKEY 0x${vectKey.toString(16).padStart(4, "0")} instead of required 0x05fa; hardware ignores this write.`,
          });
        } else {
          aircrPriGroup = (ev.value >>> 8) & 0x7;
          pushUniqueAddr(aircrAddrs, insnHex);
        }
      }
    } else if (ev.kind === "arm_nvic") {
      if (ev.value === null) continue;
      if (ev.registerBank === "iser" || ev.registerBank === "icer") {
        const wordIndex = ev.offset >>> 2;
        for (let bit = 0; bit < 32; bit += 1) {
          if (((ev.value >>> bit) & 1) !== 0) {
            const irq = wordIndex * 32 + bit;
            const st = ensureNvic(irq);
            st.enabled = ev.registerBank === "iser";
            pushUniqueAddr(st.addrs, insnHex);
          }
        }
      } else if (ev.registerBank === "ipr") {
        if (ev.accessBytes === 1) {
          const st = ensureNvic(ev.offset);
          st.priority = ev.value & 0xff;
          pushUniqueAddr(st.addrs, insnHex);
        } else {
          for (let b = 0; b < 4; b += 1) {
            const byteVal = (ev.value >>> (b * 8)) & 0xff;
            if (byteVal !== 0) {
              const st = ensureNvic(ev.offset + b);
              st.priority = byteVal;
              pushUniqueAddr(st.addrs, insnHex);
            }
          }
        }
      }
    } else if (ev.kind === "riscv_clint") {
      clintSeen = true;
      pushUniqueAddr(clintAddrs, insnHex);
      if (ev.target === "mtimecmp_64" && ev.value !== null) {
        mtimecmp64 = ev.value;
      } else if (ev.target === "mtimecmp_hi" && ev.value !== null) {
        if (ev.value === 0xffff_ffffn) {
          rv32SawAllOnesGuard = true;
        }
        mtimecmpHi = ev.value;
      } else if (ev.target === "mtimecmp_lo" && ev.value !== null) {
        if (!rv32SawAllOnesGuard && architecture === "riscv32") {
          rv32WroteLoBeforeGuard = true;
          rv32LoWriteAddr ??= insnHex;
        }
        mtimecmpLo = ev.value;
      }
    } else if (ev.kind === "riscv_csr") {
      if (ev.operand === null) continue;
      if (ev.csrName === "mie") {
        mieSeen = true;
        pushUniqueAddr(mieAddrs, insnHex);
        if (ev.op === "write") mieBits = ev.operand;
        else if (ev.op === "set") mieBits |= ev.operand;
        else mieBits &= ~ev.operand;
      } else if (ev.csrName === "mstatus") {
        if (ev.op === "write") mstatusMie = (ev.operand & 0x8n) !== 0n;
        else if (ev.op === "set" && (ev.operand & 0x8n) !== 0n)
          mstatusMie = true;
        else if (ev.op === "clear" && (ev.operand & 0x8n) !== 0n)
          mstatusMie = false;
      }
    } else if (ev.kind === "riscv_plic") {
      if (ev.value === null) continue;
      if (ev.region === "priority") {
        const irq = ev.offset >>> 2;
        if (irq > 0) {
          const st = ensurePlic(irq);
          st.priority = ev.value & 0xffff_ffff;
          st.explicitZeroPriority = st.priority === 0;
          pushUniqueAddr(st.addrs, insnHex);
        }
      } else if (ev.region === "enable") {
        const wordIdx = ev.offset >>> 2;
        for (let bit = 0; bit < 32; bit += 1) {
          const irq = wordIdx * 32 + bit;
          if (irq === 0) continue;
          if (((ev.value >>> bit) & 1) !== 0) {
            const st = ensurePlic(irq);
            st.enabled = true;
            pushUniqueAddr(st.addrs, insnHex);
          }
        }
      } else if (ev.region === "threshold") {
        plicThreshold = ev.value >>> 0;
      }
    } else if (ev.kind === "watchdog_mmio") {
      let w = watchdogMap.get(ev.peripheralName);
      if (w === undefined) {
        w = {
          name: ev.peripheralName,
          base: ev.baseAddress,
          unlocked: false,
          unlockedBeforeConfig: false,
          configWritten: false,
          started: false,
          kickCount: 0,
          prescalerDivider: null,
          reloadValue: null,
          windowValue: null,
          addrs: [],
        };
        watchdogMap.set(ev.peripheralName, w);
      }
      pushUniqueAddr(w.addrs, insnHex);
      if (ev.value === null) continue;
      if (ev.offset === 0x00) {
        // IWDG_KR
        if (ev.value === 0x5555) {
          w.unlocked = true;
          if (!w.configWritten) w.unlockedBeforeConfig = true;
        } else if (ev.value === 0xcccc) {
          w.started = true;
          w.unlocked = false;
        } else if (ev.value === 0xaaaa) {
          w.kickCount += 1;
          w.unlocked = false;
        }
      } else if (
        ev.offset === 0x04 ||
        ev.offset === 0x08 ||
        ev.offset === 0x0c
      ) {
        if (!w.unlocked) {
          const c = chargeItem();
          if (!c.ok) return c;
          anomalies.push({
            kind: "watchdog_config_without_unlock",
            severity: "high",
            subject: w.name,
            instruction_address: insnHex,
            detail: `Write ${fmtHex32(ev.value)} to ${w.name}+0x${byteToHex(ev.offset)} occurred without preceding unlock key 0x5555 in KR (+0x00); write-protected register update is ignored by hardware.`,
          });
        } else {
          w.configWritten = true;
        }
        if (ev.offset === 0x04) {
          const shift = ev.value & 0x7;
          w.prescalerDivider = Math.min(256, 4 << shift);
        } else if (ev.offset === 0x08) {
          w.reloadValue = ev.value & 0x0fff;
        } else {
          w.windowValue = ev.value & 0x0fff;
        }
      }
    }
  }

  // Finalize ARM SysTick
  if (systickSeen) {
    const c = chargeItem();
    if (!c.ok) return c;
    const enabled = systickCsr !== null ? (systickCsr & 0x1) !== 0 : false;
    const tickInt = systickCsr !== null ? (systickCsr & 0x2) !== 0 : false;
    const procClk = systickCsr !== null ? (systickCsr & 0x4) !== 0 : true;
    const ticks = systickRvr !== null ? systickRvr + 1 : null;
    const canDerive =
      coreClockHz !== undefined &&
      procClk &&
      ticks !== null &&
      systickRvr !== 0;
    timers.push({
      timer_id: "SYSTICK",
      kind: "arm_systick",
      mmio_base_address: "0xe000e010",
      enabled,
      interrupt_enabled: tickInt,
      clock_source: procClk ? "processor_clk" : "external_ref_clk",
      reload_or_compare_value:
        systickRvr === null ? null : `0x${systickRvr.toString(16)}`,
      effective_ticks: ticks === null ? null : String(ticks),
      counter_cleared_before_enable: systickCvrClearedBeforeEnable,
      rv32_safe_high_low_sequence: null,
      derived_tick_hz: canDerive
        ? Number((coreClockHz / ticks).toFixed(4))
        : null,
      derived_period_us: canDerive
        ? Number(((ticks * 1_000_000) / coreClockHz).toFixed(3))
        : null,
      instruction_addresses: systickAddrs,
    });
  }

  // Finalize RISC-V CLINT MTIMER
  if (clintSeen) {
    let resolvedCmp: bigint | null = mtimecmp64;
    let rv32Safe: boolean | null = null;
    if (architecture === "riscv32") {
      if (mtimecmpLo !== null && mtimecmpHi !== null) {
        resolvedCmp = (mtimecmpHi << 32n) | mtimecmpLo;
        rv32Safe = rv32SawAllOnesGuard && !rv32WroteLoBeforeGuard;
        if (!rv32Safe) {
          const ca = chargeItem();
          if (!ca.ok) return ca;
          anomalies.push({
            kind: "rv32_mtimecmp_non_atomic_race",
            severity: "medium",
            subject: "CLINT.mtimecmp",
            instruction_address: rv32LoWriteAddr,
            detail:
              "RV32 updated mtimecmp_lo and mtimecmp_hi without first writing 0xffffffff to mtimecmp_hi, risking a spurious timer interrupt during the 64-bit split write.",
          });
        }
      } else if (mtimecmpLo !== null) {
        resolvedCmp = mtimecmpLo;
      }
    }
    const c = chargeItem();
    if (!c.ok) return c;
    const mtie = (mieBits & (1n << 7n)) !== 0n;
    const canDerive =
      coreClockHz !== undefined &&
      resolvedCmp !== null &&
      resolvedCmp > 0n &&
      resolvedCmp <= BigInt(Number.MAX_SAFE_INTEGER);
    const cmpNum = canDerive ? Number(resolvedCmp) : null;
    timers.push({
      timer_id: "CLINT_MTIMER",
      kind: "riscv_clint_mtimer",
      mmio_base_address: fmtHexAddr(clintBase + 0x4000n, is64Bit),
      enabled: resolvedCmp !== null,
      interrupt_enabled: mtie && (mstatusMie || mieSeen),
      clock_source: "mtime_timebase",
      reload_or_compare_value:
        resolvedCmp === null ? null : `0x${resolvedCmp.toString(16)}`,
      effective_ticks: resolvedCmp === null ? null : resolvedCmp.toString(10),
      counter_cleared_before_enable: false,
      rv32_safe_high_low_sequence: rv32Safe,
      derived_tick_hz:
        cmpNum !== null ? Number((coreClockHz! / cmpNum).toFixed(4)) : null,
      derived_period_us:
        cmpNum !== null
          ? Number(((cmpNum * 1_000_000) / coreClockHz!).toFixed(3))
          : null,
      instruction_addresses: clintAddrs,
    });
  }

  // Finalize ARM AIRCR & NVIC channels
  if (aircrPriGroup !== null) {
    const c = chargeItem();
    if (!c.ok) return c;
    interruptChannels.push({
      controller: "arm_scb_aircr",
      irq_number: null,
      symbol_name: "SCB_AIRCR_PRIGROUP",
      enabled: true,
      priority_raw: null,
      priority_group_bits: aircrPriGroup,
      threshold_raw: null,
      instruction_addresses: aircrAddrs,
    });
  }

  let matchedIrqCount = 0;
  for (const irq of [...nvicIrqs.keys()].sort((a, b) => a - b)) {
    const c = chargeItem();
    if (!c.ok) return c;
    const st = nvicIrqs.get(irq)!;
    const svdName = svdCatalog?.irqNamesByNumber.get(irq);
    if (svdName !== undefined) matchedIrqCount += 1;
    interruptChannels.push({
      controller: "arm_nvic",
      irq_number: irq,
      symbol_name: svdName ?? `IRQ_${String(irq)}`,
      enabled: st.enabled,
      priority_raw: st.priority,
      priority_group_bits: aircrPriGroup,
      threshold_raw: null,
      instruction_addresses: st.addrs,
    });
  }

  // Finalize RISC-V mie CSR & PLIC channels
  if (mieSeen) {
    const csrDefs = [
      { bit: 3n, name: "MIE_MSIE" },
      { bit: 7n, name: "MIE_MTIE" },
      { bit: 11n, name: "MIE_MEIE" },
    ] as const;
    for (const def of csrDefs) {
      if (((mieBits >> def.bit) & 1n) !== 0n) {
        const c = chargeItem();
        if (!c.ok) return c;
        interruptChannels.push({
          controller: "riscv_mie_csr",
          irq_number: Number(def.bit),
          symbol_name: def.name,
          enabled: true,
          priority_raw: null,
          priority_group_bits: null,
          threshold_raw: null,
          instruction_addresses: mieAddrs,
        });
      }
    }
  }

  for (const irq of [...plicIrqs.keys()].sort((a, b) => a - b)) {
    const st = plicIrqs.get(irq)!;
    if (st.enabled && (st.explicitZeroPriority || st.priority === 0)) {
      const ca = chargeItem();
      if (!ca.ok) return ca;
      anomalies.push({
        kind: "plic_enabled_with_zero_priority",
        severity: "high",
        subject: `PLIC_IRQ_${String(irq)}`,
        instruction_address: st.addrs[0] ?? null,
        detail: `PLIC interrupt source ${String(irq)} is enabled in the enable bitmap while its priority register is 0, permanently masking delivery in RISC-V PLIC.`,
      });
    }
    const c = chargeItem();
    if (!c.ok) return c;
    const svdName = svdCatalog?.irqNamesByNumber.get(irq);
    if (svdName !== undefined) matchedIrqCount += 1;
    interruptChannels.push({
      controller: "riscv_plic",
      irq_number: irq,
      symbol_name: svdName ?? `PLIC_IRQ_${String(irq)}`,
      enabled: st.enabled,
      priority_raw: st.priority,
      priority_group_bits: null,
      threshold_raw: plicThreshold,
      instruction_addresses: st.addrs,
    });
  }

  // Finalize Watchdogs
  const matchedWatchdogPeripherals: string[] = [];
  const svdWatchdogNames = new Set(
    (svdCatalog?.watchdogs ?? []).map((w) => w.name),
  );
  for (const w of watchdogMap.values()) {
    const c = chargeItem();
    if (!c.ok) return c;
    const fromSvd = svdWatchdogNames.has(w.name);
    if (fromSvd) matchedWatchdogPeripherals.push(w.name);
    const canDeriveTimeout =
      watchdogClockHz !== undefined &&
      w.prescalerDivider !== null &&
      w.reloadValue !== null;
    watchdogs.push({
      peripheral_name: w.name,
      kind: fromSvd ? "svd_peripheral_watchdog" : "independent_keyed_watchdog",
      mmio_base_address: fmtHexAddr(w.base, is64Bit),
      unlocked_before_config: w.unlockedBeforeConfig,
      started: w.started,
      kick_count: w.kickCount,
      prescaler_divider: w.prescalerDivider,
      reload_value: w.reloadValue,
      window_value: w.windowValue,
      derived_timeout_ms: canDeriveTimeout
        ? Number(
            (
              (w.prescalerDivider! * (w.reloadValue! + 1) * 1000) /
              watchdogClockHz
            ).toFixed(3),
          )
        : null,
      instruction_addresses: w.addrs,
    });
  }

  const emitC11 = targetLanguage === "c11" || targetLanguage === "both";
  const emitRust = targetLanguage === "rust" || targetLanguage === "both";

  const c11Source = emitC11
    ? synthesizeC11Source({
        isRiscv,
        is64Bit,
        clintBase,
        plicBase,
        plicThreshold,
        timers,
        interruptChannels,
        watchdogs,
        anomalies,
      })
    : null;

  const rustSource = emitRust
    ? synthesizeRustSource({
        isRiscv,
        is64Bit,
        clintBase,
        plicBase,
        plicThreshold,
        timers,
        interruptChannels,
        watchdogs,
        anomalies,
      })
    : null;

  const totalSourceBytes =
    (c11Source === null ? 0 : Buffer.byteLength(c11Source, "utf8")) +
    (rustSource === null ? 0 : Buffer.byteLength(rustSource, "utf8"));
  if (totalSourceBytes > maxRepresentationBytes) {
    return err(
      decodeLimit(
        FIRMWARE_TIMERS_AND_WATCHDOGS_FORMAT,
        `Synthesized C11 and Rust source (${String(totalSourceBytes)} bytes) exceeded max_representation_bytes (${String(maxRepresentationBytes)}).`,
        { name: "max_representation_bytes", maximum: maxRepresentationBytes },
      ),
    );
  }

  return ok({
    timers,
    interruptChannels,
    watchdogs,
    anomalies,
    matchedIrqCount,
    matchedWatchdogPeripherals,
    c11Source,
    rustSource,
  });
};

const synthesizeC11Source = (ctx: {
  readonly isRiscv: boolean;
  readonly is64Bit: boolean;
  readonly clintBase: bigint;
  readonly plicBase: bigint;
  readonly plicThreshold: number | null;
  readonly timers: readonly FirmwareTimerRecord[];
  readonly interruptChannels: readonly FirmwareInterruptChannel[];
  readonly watchdogs: readonly FirmwareWatchdogRecord[];
  readonly anomalies: readonly FirmwareTimerWatchdogAnomaly[];
}): string => {
  const lines: string[] = [
    "/* Reconstructed bare-metal timers, interrupt controller, and watchdog setup (C11) */",
    "#include <stdint.h>",
    "",
    "#define MMIO32(addr) (*(volatile uint32_t *)(uintptr_t)(addr))",
    "#define MMIO8(addr)  (*(volatile uint8_t *)(uintptr_t)(addr))",
  ];
  if (ctx.is64Bit) {
    lines.push(
      "#define MMIO64(addr) (*(volatile uint64_t *)(uintptr_t)(addr))",
    );
  }
  for (const a of ctx.anomalies) {
    lines.push(
      `/* AUDIT [${a.severity.toUpperCase()}] ${a.kind}: ${a.detail} */`,
    );
  }
  lines.push("");

  if (!ctx.isRiscv) {
    lines.push("void firmware_timers_and_irqs_init(void) {");
    const aircr = ctx.interruptChannels.find(
      (ch) => ch.controller === "arm_scb_aircr",
    );
    if (aircr?.priority_group_bits !== null && aircr !== undefined) {
      const regVal = ((0x05fa << 16) | (aircr.priority_group_bits << 8)) >>> 0;
      lines.push(
        `    /* SCB->AIRCR: VECTKEY=0x05FA, PRIGROUP=${String(aircr.priority_group_bits)} */`,
      );
      lines.push(`    MMIO32(0xE000ED0CU) = ${fmtHex32(regVal)}U;`);
    }
    for (const ch of ctx.interruptChannels) {
      if (ch.controller !== "arm_nvic" || ch.irq_number === null) continue;
      if (ch.priority_raw !== null) {
        const iprAddr = (0xe000_e400 + ch.irq_number) >>> 0;
        lines.push(
          `    /* ${ch.symbol_name} (IRQ ${String(ch.irq_number)}) priority */`,
        );
        lines.push(
          `    MMIO8(${fmtHex32(iprAddr)}U) = 0x${byteToHex(ch.priority_raw)}U;`,
        );
      }
      if (ch.enabled) {
        const iserAddr = (0xe000_e100 + ((ch.irq_number >>> 5) << 2)) >>> 0;
        const bit = ch.irq_number & 31;
        lines.push(
          `    MMIO32(${fmtHex32(iserAddr)}U) = (1UL << ${String(bit)}); /* enable ${ch.symbol_name} */`,
        );
      }
    }
    const systick = ctx.timers.find((t) => t.kind === "arm_systick");
    if (systick !== undefined) {
      lines.push("    /* ARM Cortex-M SysTick initialization */");
      lines.push("    MMIO32(0xE000E010U) = 0U;");
      if (systick.reload_or_compare_value !== null) {
        lines.push(
          `    MMIO32(0xE000E014U) = ${systick.reload_or_compare_value}U;`,
        );
      }
      lines.push("    MMIO32(0xE000E018U) = 0U; /* clear SYST_CVR */");
      const csrVal =
        (systick.enabled ? 1 : 0) |
        (systick.interrupt_enabled ? 2 : 0) |
        (systick.clock_source === "processor_clk" ? 4 : 0);
      lines.push(`    MMIO32(0xE000E010U) = 0x${csrVal.toString(16)}U;`);
    }
    lines.push("}");
  } else {
    lines.push("void firmware_riscv_timers_and_plic_init(void) {");
    const clint = ctx.timers.find((t) => t.kind === "riscv_clint_mtimer");
    if (clint !== undefined && clint.reload_or_compare_value !== null) {
      const cmp = BigInt(clint.reload_or_compare_value);
      const cmpBase = ctx.clintBase + 0x4000n;
      if (ctx.is64Bit) {
        lines.push(
          `    MMIO64(${fmtHexAddr(cmpBase, true)}ULL) = 0x${cmp.toString(16)}ULL;`,
        );
      } else {
        const hi = Number((cmp >> 32n) & 0xffff_ffffn) >>> 0;
        const lo = Number(cmp & 0xffff_ffffn) >>> 0;
        lines.push(
          "    /* RV32 race-free 3-step mtimecmp update (RISC-V Privileged Spec 3.2.1) */",
        );
        lines.push(
          `    MMIO32(${fmtHexAddr(cmpBase + 4n, false)}U) = 0xFFFFFFFFU;`,
        );
        lines.push(
          `    MMIO32(${fmtHexAddr(cmpBase, false)}U) = ${fmtHex32(lo)}U;`,
        );
        lines.push(
          `    MMIO32(${fmtHexAddr(cmpBase + 4n, false)}U) = ${fmtHex32(hi)}U;`,
        );
      }
    }
    for (const ch of ctx.interruptChannels) {
      if (ch.controller !== "riscv_plic" || ch.irq_number === null) continue;
      if (ch.priority_raw !== null) {
        const prioAddr = ctx.plicBase + BigInt(ch.irq_number * 4);
        lines.push(
          `    MMIO32(${fmtHexAddr(prioAddr, ctx.is64Bit)}U) = ${String(ch.priority_raw)}U; /* ${ch.symbol_name} */`,
        );
      }
      if (ch.enabled) {
        const enAddr =
          ctx.plicBase + 0x2000n + BigInt((ch.irq_number >>> 5) * 4);
        const bit = ch.irq_number & 31;
        lines.push(
          `    MMIO32(${fmtHexAddr(enAddr, ctx.is64Bit)}U) |= (1UL << ${String(bit)});`,
        );
      }
    }
    if (ctx.plicThreshold !== null) {
      lines.push(
        `    MMIO32(${fmtHexAddr(ctx.plicBase + 0x20_0000n, ctx.is64Bit)}U) = ${String(ctx.plicThreshold)}U;`,
      );
    }
    lines.push("}");
  }

  for (const w of ctx.watchdogs) {
    const fnSuffix = sanitizeIdent(w.peripheral_name.toLowerCase());
    lines.push("");
    lines.push(`void watchdog_${fnSuffix}_init(void) {`);
    lines.push(
      `    MMIO32(${w.mmio_base_address}U + 0x00U) = 0x00005555U; /* unlock */`,
    );
    if (w.prescaler_divider !== null) {
      const prCode = Math.max(0, Math.log2(w.prescaler_divider / 4) | 0);
      lines.push(
        `    MMIO32(${w.mmio_base_address}U + 0x04U) = ${String(prCode)}U; /* divider /${String(w.prescaler_divider)} */`,
      );
    }
    if (w.reload_value !== null) {
      lines.push(
        `    MMIO32(${w.mmio_base_address}U + 0x08U) = 0x${w.reload_value.toString(16)}U;`,
      );
    }
    if (w.window_value !== null) {
      lines.push(
        `    MMIO32(${w.mmio_base_address}U + 0x0CU) = 0x${w.window_value.toString(16)}U;`,
      );
    }
    if (w.started) {
      lines.push(
        `    MMIO32(${w.mmio_base_address}U + 0x00U) = 0x0000CCCCU; /* start */`,
      );
    }
    lines.push("}");
    lines.push(`void watchdog_${fnSuffix}_kick(void) {`);
    lines.push(
      `    MMIO32(${w.mmio_base_address}U + 0x00U) = 0x0000AAAAU; /* reload */`,
    );
    lines.push("}");
  }

  return `${lines.join("\n")}\n`;
};

const synthesizeRustSource = (ctx: {
  readonly isRiscv: boolean;
  readonly is64Bit: boolean;
  readonly clintBase: bigint;
  readonly plicBase: bigint;
  readonly plicThreshold: number | null;
  readonly timers: readonly FirmwareTimerRecord[];
  readonly interruptChannels: readonly FirmwareInterruptChannel[];
  readonly watchdogs: readonly FirmwareWatchdogRecord[];
  readonly anomalies: readonly FirmwareTimerWatchdogAnomaly[];
}): string => {
  const lines: string[] = [
    "#![no_std]",
    "// Reconstructed bare-metal timers, interrupt controller, and watchdog module (Rust)",
    "use core::ptr::{read_volatile, write_volatile};",
    "",
  ];
  for (const a of ctx.anomalies) {
    lines.push(`// AUDIT [${a.severity.toUpperCase()}] ${a.kind}: ${a.detail}`);
  }

  if (!ctx.isRiscv) {
    lines.push("pub unsafe fn init_timers_and_nvic() {");
    const aircr = ctx.interruptChannels.find(
      (ch) => ch.controller === "arm_scb_aircr",
    );
    if (aircr?.priority_group_bits !== null && aircr !== undefined) {
      const regVal = ((0x05fa << 16) | (aircr.priority_group_bits << 8)) >>> 0;
      lines.push(
        `    unsafe { write_volatile(0xE000_ED0C as *mut u32, ${fmtHex32(regVal)}); }`,
      );
    }
    for (const ch of ctx.interruptChannels) {
      if (ch.controller !== "arm_nvic" || ch.irq_number === null) continue;
      if (ch.priority_raw !== null) {
        const iprAddr = (0xe000_e400 + ch.irq_number) >>> 0;
        lines.push(
          `    unsafe { write_volatile(${fmtHex32(iprAddr)} as *mut u8, 0x${byteToHex(ch.priority_raw)}); } // ${ch.symbol_name}`,
        );
      }
      if (ch.enabled) {
        const iserAddr = (0xe000_e100 + ((ch.irq_number >>> 5) << 2)) >>> 0;
        const bit = ch.irq_number & 31;
        lines.push(
          `    unsafe { write_volatile(${fmtHex32(iserAddr)} as *mut u32, 1u32 << ${String(bit)}); } // ${ch.symbol_name}`,
        );
      }
    }
    const systick = ctx.timers.find((t) => t.kind === "arm_systick");
    if (systick !== undefined) {
      lines.push("    unsafe {");
      lines.push("        write_volatile(0xE000_E010 as *mut u32, 0);");
      if (systick.reload_or_compare_value !== null) {
        lines.push(
          `        write_volatile(0xE000_E014 as *mut u32, ${systick.reload_or_compare_value});`,
        );
      }
      lines.push("        write_volatile(0xE000_E018 as *mut u32, 0);");
      const csrVal =
        (systick.enabled ? 1 : 0) |
        (systick.interrupt_enabled ? 2 : 0) |
        (systick.clock_source === "processor_clk" ? 4 : 0);
      lines.push(
        `        write_volatile(0xE000_E010 as *mut u32, 0x${csrVal.toString(16)});`,
      );
      lines.push("    }");
    }
    lines.push("}");
  } else {
    lines.push("pub unsafe fn init_riscv_timers_and_plic() {");
    const clint = ctx.timers.find((t) => t.kind === "riscv_clint_mtimer");
    if (clint !== undefined && clint.reload_or_compare_value !== null) {
      const cmp = BigInt(clint.reload_or_compare_value);
      const cmpBase = ctx.clintBase + 0x4000n;
      if (ctx.is64Bit) {
        lines.push(
          `    unsafe { write_volatile(${fmtHexAddr(cmpBase, true)} as *mut u64, 0x${cmp.toString(16)}); }`,
        );
      } else {
        const hi = Number((cmp >> 32n) & 0xffff_ffffn) >>> 0;
        const lo = Number(cmp & 0xffff_ffffn) >>> 0;
        lines.push("    unsafe {");
        lines.push(
          `        write_volatile(${fmtHexAddr(cmpBase + 4n, false)} as *mut u32, 0xFFFF_FFFF);`,
        );
        lines.push(
          `        write_volatile(${fmtHexAddr(cmpBase, false)} as *mut u32, ${fmtHex32(lo)});`,
        );
        lines.push(
          `        write_volatile(${fmtHexAddr(cmpBase + 4n, false)} as *mut u32, ${fmtHex32(hi)});`,
        );
        lines.push("    }");
      }
    }
    for (const ch of ctx.interruptChannels) {
      if (ch.controller !== "riscv_plic" || ch.irq_number === null) continue;
      if (ch.priority_raw !== null) {
        const prioAddr = ctx.plicBase + BigInt(ch.irq_number * 4);
        lines.push(
          `    unsafe { write_volatile(${fmtHexAddr(prioAddr, ctx.is64Bit)} as *mut u32, ${String(ch.priority_raw)}); } // ${ch.symbol_name}`,
        );
      }
      if (ch.enabled) {
        const enAddr =
          ctx.plicBase + 0x2000n + BigInt((ch.irq_number >>> 5) * 4);
        const bit = ch.irq_number & 31;
        lines.push("    unsafe {");
        lines.push(
          `        let prev = read_volatile(${fmtHexAddr(enAddr, ctx.is64Bit)} as *const u32);`,
        );
        lines.push(
          `        write_volatile(${fmtHexAddr(enAddr, ctx.is64Bit)} as *mut u32, prev | (1u32 << ${String(bit)}));`,
        );
        lines.push("    }");
      }
    }
    if (ctx.plicThreshold !== null) {
      lines.push(
        `    unsafe { write_volatile(${fmtHexAddr(ctx.plicBase + 0x20_0000n, ctx.is64Bit)} as *mut u32, ${String(ctx.plicThreshold)}); }`,
      );
    }
    lines.push("}");
  }

  for (const w of ctx.watchdogs) {
    const modName = sanitizeIdent(w.peripheral_name.toLowerCase());
    lines.push("");
    lines.push(`pub mod watchdog_${modName} {`);
    lines.push("    use core::ptr::write_volatile;");
    lines.push(`    const BASE: usize = ${w.mmio_base_address};`);
    lines.push("    pub unsafe fn init() {");
    lines.push("        unsafe {");
    lines.push(
      "            write_volatile((BASE + 0x00) as *mut u32, 0x5555);",
    );
    if (w.prescaler_divider !== null) {
      const prCode = Math.max(0, Math.log2(w.prescaler_divider / 4) | 0);
      lines.push(
        `            write_volatile((BASE + 0x04) as *mut u32, ${String(prCode)});`,
      );
    }
    if (w.reload_value !== null) {
      lines.push(
        `            write_volatile((BASE + 0x08) as *mut u32, 0x${w.reload_value.toString(16)});`,
      );
    }
    if (w.window_value !== null) {
      lines.push(
        `            write_volatile((BASE + 0x0C) as *mut u32, 0x${w.window_value.toString(16)});`,
      );
    }
    if (w.started) {
      lines.push(
        "            write_volatile((BASE + 0x00) as *mut u32, 0xCCCC);",
      );
    }
    lines.push("        }");
    lines.push("    }");
    lines.push("    #[inline]");
    lines.push("    pub unsafe fn kick() {");
    lines.push(
      "        unsafe { write_volatile((BASE + 0x00) as *mut u32, 0xAAAA); }",
    );
    lines.push("    }");
    lines.push("}");
  }

  return `${lines.join("\n")}\n`;
};
