import { CoverageAccumulator } from "../coverageAccumulator.js";
import {
  decodeLimit,
  malformedInput,
  type ParseFailureError,
} from "../parseFailure.js";
import { err, ok, type Result } from "../result.js";
import {
  formatHex32,
  type FirmwareStartupIsrsReport,
  type StartupSynthesisLanguage,
  type SynthesizedIsrHandler,
} from "./firmwareStartupIsrs.js";
import {
  inferRamLayout,
  synthesizeStartupProjectSources,
} from "./firmwareStartupIsrsCodegen.js";
import {
  inspectIsrHandlerBody,
  liftStartupRoutine,
  type LiftedStartupResult,
} from "./firmwareStartupIsrsLifters.js";
import type { SvdMmioPeripheralRange } from "./firmwareStartupIsrsSvdMmio.js";
import type { SvdIrqLookupEntry } from "./firmwareSvdInterrupts.js";
import type { FirmwareVectorArchitecture } from "./firmwareVectorTable.js";
import { parseFirmwareVectorTable } from "./firmwareVectorTableParser.js";

const FORMAT = "firmware-startup-isrs";

export interface ParseFirmwareStartupIsrsOptions {
  readonly artifact: {
    readonly path: string;
    readonly sha256: string;
    readonly bytes: number;
  };
  readonly architecture: FirmwareVectorArchitecture;
  readonly baseAddressHex: string;
  readonly vectorTableOffset: number;
  readonly bootEntryOffset?: number | undefined;
  readonly targetLanguage: StartupSynthesisLanguage;
  readonly maxVectorEntries: number;
  readonly maxBootScanBytes: number;
  readonly maxIsrHandlers: number;
  readonly maxIsrScanBytes: number;
  readonly maxRepresentationBytes: number;
  readonly fileBytes: Buffer;
  readonly svdSupplied: boolean;
  readonly svdByIrq: ReadonlyMap<number, SvdIrqLookupEntry>;
  readonly svdPeripherals: readonly SvdMmioPeripheralRange[];
  readonly svdSkipped: readonly string[];
}

export type FirmwareStartupIsrsParseError =
  | ParseFailureError<"malformed">
  | ParseFailureError<"limit">;

const mergeIntervalsTotal = (
  intervals: readonly { readonly start: number; readonly end: number }[],
): number => {
  const valid = intervals
    .filter((iv) => iv.end > iv.start)
    .sort((a, b) => a.start - b.start);
  if (valid.length === 0) return 0;
  let total = 0;
  let curStart = valid[0]!.start;
  let curEnd = valid[0]!.end;
  for (let i = 1; i < valid.length; i += 1) {
    const iv = valid[i]!;
    if (iv.start <= curEnd) {
      if (iv.end > curEnd) curEnd = iv.end;
    } else {
      total += curEnd - curStart;
      curStart = iv.start;
      curEnd = iv.end;
    }
  }
  total += curEnd - curStart;
  return total;
};

/** Cooperative step generator reconstructing bare-metal startup runtime, memory layout, and ISR bindings. */
export function* parseFirmwareStartupIsrsSteps(
  options: ParseFirmwareStartupIsrsOptions,
): Generator<
  "step",
  Result<FirmwareStartupIsrsReport, FirmwareStartupIsrsParseError>,
  void
> {
  const {
    artifact,
    architecture,
    baseAddressHex,
    vectorTableOffset,
    bootEntryOffset,
    targetLanguage,
    maxVectorEntries,
    maxBootScanBytes,
    maxIsrHandlers,
    maxIsrScanBytes,
    maxRepresentationBytes,
    fileBytes,
    svdSupplied,
    svdByIrq,
    svdPeripherals,
    svdSkipped,
  } = options;

  const isArm = architecture !== "riscv";
  const baseAddress = Number.parseInt(baseAddressHex.slice(2), 16) >>> 0;
  if (baseAddress % 4 !== 0) {
    return err(
      malformedInput(
        FORMAT,
        `base_address (${baseAddressHex}) must be 4-byte aligned for ${architecture}.`,
      ),
    );
  }
  if (baseAddress + artifact.bytes > 0x1_0000_0000) {
    return err(
      malformedInput(
        FORMAT,
        `base_address (${baseAddressHex}) + artifact size (${String(artifact.bytes)}) overflows the 32-bit address space.`,
      ),
    );
  }
  if (
    bootEntryOffset !== undefined &&
    (bootEntryOffset >= artifact.bytes || artifact.bytes - bootEntryOffset < 2)
  ) {
    return err(
      malformedInput(
        FORMAT,
        `boot_entry_offset (${String(bootEntryOffset)}) leaves fewer than 2 instruction bytes in the ${String(artifact.bytes)}-byte file.`,
      ),
    );
  }

  const maxTableBytes = maxVectorEntries * 4 + 4;
  const tableEnd = Math.min(
    fileBytes.length,
    vectorTableOffset + maxTableBytes,
  );
  const tableSlice = fileBytes.subarray(vectorTableOffset, tableEnd);

  const vtRes = parseFirmwareVectorTable({
    artifact,
    architecture,
    baseAddressHex,
    vectorTableOffset,
    maxEntries: maxVectorEntries,
    tableBytes: tableSlice,
    svdSupplied,
    svdMap: svdByIrq,
    svdSkipped,
  });
  if (!vtRes.ok) return vtRes;
  const vt = vtRes.value;

  const examinedIntervals: { start: number; end: number }[] = [
    { start: vt.table_file_range.start, end: vt.table_file_range.end },
  ];

  // Resolve startup entry point
  let entryAddress: string | null = null;
  let entryFileOffset: number | null = null;
  let entryBasis: FirmwareStartupIsrsReport["startup_analysis"]["entry_basis"] =
    "unavailable";

  if (bootEntryOffset !== undefined) {
    entryFileOffset = bootEntryOffset;
    entryAddress = formatHex32(baseAddress + bootEntryOffset);
    entryBasis = "caller_boot_entry_offset";
  } else if (isArm && vt.reset_code_address !== null) {
    const resetNum = Number.parseInt(vt.reset_code_address.slice(2), 16) >>> 0;
    entryAddress = vt.reset_code_address;
    entryBasis = "vector_reset_slot";
    if (resetNum >= baseAddress && resetNum < baseAddress + fileBytes.length) {
      entryFileOffset = resetNum - baseAddress;
    }
  } else if (!isArm && vt.trap_entry_address !== null) {
    const trapNum = Number.parseInt(vt.trap_entry_address.slice(2), 16) >>> 0;
    entryAddress = vt.trap_entry_address;
    entryBasis = "riscv_slot0_target";
    if (trapNum >= baseAddress && trapNum < baseAddress + fileBytes.length) {
      entryFileOffset = trapNum - baseAddress;
    }
  }

  const emitC11 = targetLanguage === "c11" || targetLanguage === "both";
  const emitRust = targetLanguage === "rust" || targetLanguage === "both";

  const startup: LiftedStartupResult =
    entryFileOffset !== null
      ? liftStartupRoutine({
          fileBytes,
          isArm,
          baseAddress,
          entryOffset: entryFileOffset,
          maxScanBytes: maxBootScanBytes,
          emitC11,
          emitRust,
        })
      : {
          examinedBytes: 0,
          stages: [],
          dataSection: null,
          bssSection: null,
          globalPointer: null,
          explicitStackPointer: null,
          fpuEnabled: false,
          vtorOrMtvecConfigured: null,
          bootCallees: [],
        };

  if (entryFileOffset !== null && startup.examinedBytes > 0) {
    examinedIntervals.push({
      start: entryFileOffset,
      end: entryFileOffset + startup.examinedBytes,
    });
  }

  yield "step";

  // Group active vector/trap slots by target_code_address
  interface HandlerGroup {
    readonly targetAddressHex: string;
    readonly targetAddressNum: number;
    readonly slots: {
      readonly slot_index: number;
      readonly irq_number: number | null;
      readonly name: string | null;
    }[];
  }
  const groupByAddr = new Map<string, HandlerGroup>();
  if (isArm) {
    for (const e of vt.arm_entries) {
      if (e.status !== "active" || e.target_code_address === null) continue;
      let grp = groupByAddr.get(e.target_code_address);
      if (grp === undefined) {
        grp = {
          targetAddressHex: e.target_code_address,
          targetAddressNum:
            Number.parseInt(e.target_code_address.slice(2), 16) >>> 0,
          slots: [],
        };
        groupByAddr.set(e.target_code_address, grp);
      }
      grp.slots.push({
        slot_index: e.slot_index,
        irq_number: e.irq_number,
        name: e.name,
      });
    }
  } else {
    for (const s of vt.riscv_slots) {
      if (s.target_code_address === null) continue;
      let grp = groupByAddr.get(s.target_code_address);
      if (grp === undefined) {
        grp = {
          targetAddressHex: s.target_code_address,
          targetAddressNum:
            Number.parseInt(s.target_code_address.slice(2), 16) >>> 0,
          slots: [],
        };
        groupByAddr.set(s.target_code_address, grp);
      }
      grp.slots.push({
        slot_index: s.slot_index,
        irq_number: s.slot_index >= 16 ? s.slot_index : null,
        name: s.name,
      });
    }
  }

  const distinctGroups = [...groupByAddr.values()];
  if (distinctGroups.length > maxIsrHandlers) {
    return err(
      decodeLimit(
        FORMAT,
        `Vector table references ${String(distinctGroups.length)} distinct handler entry points, exceeding max_isr_handlers (${String(maxIsrHandlers)}).`,
        {
          name: "max_isr_handlers",
          maximum: maxIsrHandlers,
          required: distinctGroups.length,
        },
      ),
    );
  }

  const matchedMmioPeripherals = new Set<string>();
  let emittedDefaultHandler = false;
  const rawHandlers: Omit<
    SynthesizedIsrHandler,
    "c11_function" | "rust_function"
  >[] = [];

  for (let idx = 0; idx < distinctGroups.length; idx += 1) {
    if ((idx & 15) === 15) yield "step";
    const grp = distinctGroups[idx]!;
    const primarySlot = grp.slots[0]!;
    const isResetSlot =
      isArm &&
      vt.reset_code_address !== null &&
      grp.targetAddressHex === vt.reset_code_address;

    let handlerName: string;
    let rustKind: SynthesizedIsrHandler["rust_binding_kind"];
    if (isResetSlot) {
      handlerName = "Reset_Handler";
      rustKind = "entry";
    } else if (grp.slots.length >= 2) {
      if (!emittedDefaultHandler) {
        emittedDefaultHandler = true;
        handlerName = "DefaultHandler";
        rustKind = "shared_default_handler";
      } else {
        handlerName = `SharedHandler_${grp.targetAddressHex.slice(2)}`;
        rustKind = isArm ? "cortex_m_interrupt" : "riscv_trap_handler";
      }
    } else if (isArm && primarySlot.slot_index < 16) {
      const baseName =
        primarySlot.name ?? `Exception_${String(primarySlot.slot_index)}`;
      handlerName = `${baseName}_Handler`;
      rustKind =
        primarySlot.name !== null ? "cortex_m_exception" : "cortex_m_interrupt";
    } else if (isArm) {
      const irqLabel =
        primarySlot.name ??
        `IRQ${String(primarySlot.irq_number ?? primarySlot.slot_index - 16)}`;
      handlerName = irqLabel.endsWith("_IRQHandler")
        ? irqLabel
        : `${irqLabel}_IRQHandler`;
      rustKind = "cortex_m_interrupt";
    } else {
      const rvLabel =
        primarySlot.name ?? `TrapSlot${String(primarySlot.slot_index)}`;
      handlerName = `${rvLabel}_Handler`;
      rustKind = "riscv_trap_handler";
    }

    if (isResetSlot) {
      const inImg =
        grp.targetAddressNum >= baseAddress &&
        grp.targetAddressNum < baseAddress + fileBytes.length;
      rawHandlers.push({
        handler_index: idx,
        handler_name: handlerName,
        rust_binding_kind: rustKind,
        target_code_address: grp.targetAddressHex,
        file_offset: inImg ? grp.targetAddressNum - baseAddress : null,
        bound_slots: grp.slots,
        classification: inImg ? "reset_entry" : "out_of_image",
        examined_bytes: inImg ? startup.examinedBytes : 0,
        mmio_operations: [],
        callees: startup.bootCallees.map((c) => c.target_address),
      });
      continue;
    }

    const inspected = inspectIsrHandlerBody({
      fileBytes,
      isArm,
      baseAddress,
      targetAddress: grp.targetAddressNum,
      maxScanBytes: maxIsrScanBytes,
      svdPeripherals,
    });
    for (const p of inspected.matchedPeripherals) {
      matchedMmioPeripherals.add(p);
    }
    if (inspected.fileOffset !== null && inspected.examinedBytes > 0) {
      examinedIntervals.push({
        start: inspected.fileOffset,
        end: inspected.fileOffset + inspected.examinedBytes,
      });
    }

    rawHandlers.push({
      handler_index: idx,
      handler_name: handlerName,
      rust_binding_kind: rustKind,
      target_code_address: grp.targetAddressHex,
      file_offset: inspected.fileOffset,
      bound_slots: grp.slots,
      classification: inspected.classification,
      examined_bytes: inspected.examinedBytes,
      mmio_operations: [...inspected.mmioOperations],
      callees: [...inspected.callees],
    });
  }

  const rawLayout = inferRamLayout({
    isArm,
    initialSpHex: vt.initial_stack_pointer,
    startup,
  });
  const memoryLayout: FirmwareStartupIsrsReport["memory_layout"] = {
    flash_origin: formatHex32(baseAddress),
    flash_min_bytes: Math.max(artifact.bytes, 1),
    initial_stack_pointer: rawLayout.initial_stack_pointer,
    global_pointer: rawLayout.global_pointer,
    inferred_ram_origin: rawLayout.inferred_ram_origin,
    inferred_ram_min_bytes: rawLayout.inferred_ram_min_bytes,
    ram_basis: rawLayout.ram_basis,
    data_section: rawLayout.data_section,
    bss_section: rawLayout.bss_section,
  };

  yield "step";

  const synthRes = synthesizeStartupProjectSources({
    isArm,
    vectorTable: vt,
    flashOriginHex: formatHex32(baseAddress),
    flashMinBytes: artifact.bytes,
    memoryLayout,
    startup,
    rawHandlers,
    targetLanguage,
    maxRepresentationBytes,
  });
  if (!synthRes.ok) return synthRes;

  const examinedTotal = Math.min(
    artifact.bytes,
    mergeIntervalsTotal(examinedIntervals),
  );

  // not-an-allowance: summary tallies over bounded synthesized ISR handlers
  let trapStubs = 0;
  // not-an-allowance: summary tallies over bounded synthesized ISR handlers
  let returnStubs = 0;
  // not-an-allowance: summary tallies over bounded synthesized ISR handlers
  let activeLogic = 0;
  // not-an-allowance: summary tallies over bounded synthesized ISR handlers
  let outOfImg = 0;
  for (const h of synthRes.value.finalizedHandlers) {
    if (h.classification === "infinite_trap_stub") trapStubs += 1;
    else if (h.classification === "return_stub") returnStubs += 1;
    else if (
      h.classification === "active_isr" ||
      h.classification === "reset_entry"
    )
      activeLogic += 1;
    else if (h.classification === "out_of_image") outOfImg += 1;
  }

  const coverage = new CoverageAccumulator().recordComplete();
  if (vt.coverage.status !== "complete") {
    coverage.recordOmission("vector table scan stopped before end of image");
  }
  if (examinedTotal < artifact.bytes) {
    coverage.recordOmission(
      "non-vector/non-ISR code and read-only data bytes outside startup and ISR entry windows were not disassembled",
    );
  }
  if (outOfImg > 0) {
    coverage.recordOmission(
      "one or more vector targets point outside the image",
    );
  }

  const limitations: string[] = [
    ...vt.limitations,
    "Synthesized linker.ld and memory.x record minimum Flash/RAM bounds observed from the image size, InitialSP, and Reset_Handler .data/.bss loops; physical MCU Flash/SRAM capacity beyond those bounds is not encoded in raw binary bytes.",
  ];
  if (!svdSupplied) {
    limitations.push(
      "No svd_xml profile was supplied; external IRQ handlers use numeric IRQ<n>_IRQHandler names and non-architectural ISR MMIO writes retain raw hex addresses.",
    );
  }

  return ok({
    artifact,
    architecture,
    base_address: formatHex32(baseAddress),
    target_language: targetLanguage,
    vector_table_offset: vectorTableOffset,
    vector_table_address: vt.vector_table_address,
    coverage: {
      status: coverage.finalizeKnown(),
      examined_bytes: examinedTotal,
      total_file_bytes: artifact.bytes,
    },
    counts: {
      decoded_vector_slots: vt.examined_entries,
      active_vector_slots: isArm
        ? vt.active_arm_entry_count
        : vt.recognized_riscv_slot_count,
      synthesized_isr_handlers: synthRes.value.finalizedHandlers.length,
      trap_stub_handlers: trapStubs,
      return_stub_handlers: returnStubs,
      active_logic_handlers: activeLogic,
      out_of_image_handlers: outOfImg,
      recovered_startup_stages: startup.stages.length,
    },
    memory_layout: memoryLayout,
    startup_analysis: {
      entry_address: entryAddress,
      entry_file_offset: entryFileOffset,
      entry_basis: entryBasis,
      fpu_enabled: startup.fpuEnabled,
      vtor_or_mtvec_configured: startup.vtorOrMtvecConfigured,
      boot_callees: [...startup.bootCallees],
      stages: [...startup.stages],
    },
    isr_handlers: [...synthRes.value.finalizedHandlers],
    svd_profile: {
      supplied: svdSupplied,
      mapped_irq_count: vt.svd_interrupts.mapped_irq_count,
      matched_mmio_peripherals: matchedMmioPeripherals.size,
    },
    generated_project: {
      gnu_linker_script: synthRes.value.gnuLinkerScript,
      rust_memory_x: synthRes.value.rustMemoryX,
      c11_startup_source: synthRes.value.c11StartupSource,
      rust_rt_source: synthRes.value.rustRtSource,
    },
    anomalies: [...vt.anomalies],
    limitations,
  });
}

/** Synchronous wrapper over `parseFirmwareStartupIsrsSteps` for unit tests and in-memory callers. */
export const parseFirmwareStartupIsrs = (
  options: ParseFirmwareStartupIsrsOptions,
): Result<FirmwareStartupIsrsReport, FirmwareStartupIsrsParseError> => {
  const gen = parseFirmwareStartupIsrsSteps(options);
  while (true) {
    const next = gen.next();
    if (next.done) return next.value;
  }
};
