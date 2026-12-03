import {
  formatStartupHex,
  type StartupAnomaly,
  type StartupArchitecture,
  type StartupEarlyHardwareWrite,
  type StartupLinkerFormat,
  type StartupMemoryRegion,
  type StartupSectionLoop,
  type StartupTargetLanguage,
} from "./firmwareStartupAndLinker.js";
import type { DecodedStartupFacts } from "./firmwareStartupAndLinkerDecoders.js";

const roundUpPage = (bytes: bigint, granularity = 1024n): number => {
  if (bytes <= 0n) return Number(granularity);
  const rem = bytes % granularity;
  const aligned = rem === 0n ? bytes : bytes + (granularity - rem);
  return aligned > 0x7fff_ffffn ? 0x7fff_ffff : Number(aligned);
};

export const deriveMemoryRegionsAndAnomalies = (options: {
  readonly architecture: StartupArchitecture;
  readonly baseAddress: bigint;
  readonly artifactSizeBytes: number;
  readonly flashSizeBytes: number | null;
  readonly sramSizeBytes: number | null;
  readonly facts: DecodedStartupFacts;
}): {
  readonly memoryRegions: readonly StartupMemoryRegion[];
  readonly anomalies: readonly StartupAnomaly[];
} => {
  const {
    architecture,
    baseAddress,
    artifactSizeBytes,
    flashSizeBytes,
    sramSizeBytes,
    facts,
  } = options;
  const anomalies: StartupAnomaly[] = [];

  // 1. Audit InitialSP alignment and SRAM separation
  const spAlign =
    architecture === "riscv32" || architecture === "riscv64" ? 16n : 8n;
  if (facts.initialStackPointer !== null) {
    if (
      facts.initialStackPointer === 0n ||
      facts.initialStackPointer === 0xffff_ffffn
    ) {
      anomalies.push({
        code: "initial_sp_outside_sram",
        severity: "error",
        instruction_address:
          facts.resetEntryAddress === null
            ? null
            : formatStartupHex(facts.resetEntryAddress),
        detail: `Initial stack pointer ${formatStartupHex(facts.initialStackPointer)} is uninitialized (zero or erased flash word).`,
      });
    } else {
      if (facts.initialStackPointer % spAlign !== 0n) {
        anomalies.push({
          code: "initial_sp_misaligned",
          severity: "warning",
          instruction_address: null,
          detail: `Initial stack pointer ${formatStartupHex(facts.initialStackPointer)} is not ${String(spAlign)}-byte ABI aligned for ${architecture}.`,
        });
      }
      const flashEnd = baseAddress + BigInt(artifactSizeBytes);
      if (
        facts.initialStackPointer > baseAddress &&
        facts.initialStackPointer <= flashEnd
      ) {
        anomalies.push({
          code: "initial_sp_outside_sram",
          severity: "error",
          instruction_address: null,
          detail: `Initial stack pointer ${formatStartupHex(facts.initialStackPointer)} lies inside the mapped Flash image [${formatStartupHex(baseAddress)}, ${formatStartupHex(flashEnd)}).`,
        });
      }
    }
  }

  // 2. Audit FPU-before-enable and VTOR/mtvec alignment
  if (facts.fpuUsedBeforeEnableAddress !== null) {
    anomalies.push({
      code: "fpu_instruction_before_enable",
      severity: "error",
      instruction_address: formatStartupHex(facts.fpuUsedBeforeEnableAddress),
      detail: `Floating-point instruction at ${formatStartupHex(facts.fpuUsedBeforeEnableAddress)} executes before ${architecture.startsWith("riscv") ? "mstatus.FS" : "SCB->CPACR CP10/CP11"} enablement.`,
    });
  }

  for (const w of facts.earlyWrites) {
    if (w.subsystem === "scb_vtor") {
      const vtor = BigInt(w.written_value);
      if ((vtor & 0x7fn) !== 0n) {
        anomalies.push({
          code: "vtor_misaligned",
          severity: "error",
          instruction_address: w.instruction_address,
          detail: `SCB->VTOR write ${w.written_value} at ${w.instruction_address} violates the 128-byte architectural alignment minimum.`,
        });
      }
    } else if (w.subsystem === "riscv_mtvec") {
      const mtvec = BigInt(w.written_value);
      const mode = mtvec & 0x3n;
      if (mode > 1n) {
        anomalies.push({
          code: "vtor_misaligned",
          severity: "warning",
          instruction_address: w.instruction_address,
          detail: `mtvec write ${w.written_value} at ${w.instruction_address} uses reserved/non-standard low mode bits (${String(mode)}).`,
        });
      }
    }
  }

  // 3. Audit section copy/zero loops & compute Flash / SRAM extents
  let maxFlashEnd = baseAddress + BigInt(Math.max(4, artifactSizeBytes));
  let minSramAddr: bigint | null = null;
  let maxSramEnd: bigint | null = null;

  const recordSramSpan = (start: bigint, end: bigint): void => {
    if (minSramAddr === null || start < minSramAddr) minSramAddr = start;
    if (maxSramEnd === null || end > maxSramEnd) maxSramEnd = end;
  };

  for (const loop of facts.sectionLoops) {
    const vmaStart = BigInt(loop.vma_start_address);
    const vmaEnd = BigInt(loop.vma_end_address);
    const len = BigInt(loop.byte_length);
    const width = BigInt(loop.access_width_bytes);
    recordSramSpan(vmaStart, vmaEnd);

    if (
      width > 1n &&
      (vmaStart % width !== 0n ||
        vmaEnd % width !== 0n ||
        (loop.lma_start_address !== null &&
          BigInt(loop.lma_start_address) % width !== 0n))
    ) {
      anomalies.push({
        code: "unaligned_word_section_bounds",
        severity: "error",
        instruction_address: loop.instruction_address,
        detail: `${loop.kind} loop at ${loop.instruction_address} uses ${String(loop.access_width_bytes)}-byte transfers on unaligned section bounds (${loop.vma_start_address}..${loop.vma_end_address}${loop.lma_start_address === null ? "" : `, LMA ${loop.lma_start_address}`}).`,
      });
    }

    if (loop.kind === "data_copy" && loop.lma_start_address !== null) {
      const lmaStart = BigInt(loop.lma_start_address);
      const lmaEnd = lmaStart + len;
      if (
        lmaStart >= baseAddress &&
        lmaEnd > maxFlashEnd &&
        lmaStart < baseAddress + 0x1000_0000n
      ) {
        maxFlashEnd = lmaEnd;
      }
      const overlaps =
        len > 0n &&
        lmaStart !== vmaStart &&
        lmaStart < vmaEnd &&
        vmaStart < lmaEnd;
      if (overlaps) {
        anomalies.push({
          code: "data_lma_vma_overlap",
          severity: "error",
          instruction_address: loop.instruction_address,
          detail: `.data copy loop at ${loop.instruction_address} copies [${loop.lma_start_address}, ${formatStartupHex(lmaEnd)}) onto overlapping VMA [${loop.vma_start_address}, ${loop.vma_end_address}) without memmove overlap handling.`,
        });
      }
    }
  }

  if (
    facts.initialStackPointer !== null &&
    facts.initialStackPointer > 0n &&
    facts.initialStackPointer !== 0xffff_ffffn &&
    !(
      facts.initialStackPointer > baseAddress &&
      facts.initialStackPointer <= baseAddress + BigInt(artifactSizeBytes)
    )
  ) {
    if (minSramAddr === null) {
      // Infer canonical SRAM base (e.g., 0x20000000 on Cortex-M or 64 KiB below SP)
      const inferredBase =
        architecture === "arm-thumb" &&
        facts.initialStackPointer > 0x2000_0000n &&
        facts.initialStackPointer <= 0x2010_0000n
          ? 0x2000_0000n
          : facts.initialStackPointer & ~0xffffn;
      recordSramSpan(inferredBase, facts.initialStackPointer);
    } else if (facts.initialStackPointer > maxSramEnd!) {
      maxSramEnd = facts.initialStackPointer;
    }
  }

  const regions: StartupMemoryRegion[] = [
    {
      name: "FLASH",
      origin_address: formatStartupHex(baseAddress),
      length_bytes:
        flashSizeBytes ?? roundUpPage(maxFlashEnd - baseAddress, 1024n),
      length_basis:
        flashSizeBytes !== null ? "caller_supplied" : "derived_minimum",
      attributes: "rx",
    },
  ];

  if (
    minSramAddr !== null &&
    maxSramEnd !== null &&
    maxSramEnd >= minSramAddr
  ) {
    // Align SRAM origin down to 4 KiB page when derived from section symbols near start of SRAM
    const sramOrigin = minSramAddr & ~0xfffn;
    regions.push({
      name: "RAM",
      origin_address: formatStartupHex(sramOrigin),
      length_bytes:
        sramSizeBytes ?? roundUpPage(maxSramEnd - sramOrigin, 1024n),
      length_basis:
        sramSizeBytes !== null ? "caller_supplied" : "derived_minimum",
      attributes: "rwx",
    });
  }

  return { memoryRegions: regions, anomalies };
};

export const synthesizeStartupAndLinkerSources = (options: {
  readonly architecture: StartupArchitecture;
  readonly targetLanguage: StartupTargetLanguage;
  readonly linkerFormat: StartupLinkerFormat;
  readonly facts: DecodedStartupFacts;
  readonly memoryRegions: readonly StartupMemoryRegion[];
  readonly earlyWrites: readonly StartupEarlyHardwareWrite[];
  readonly sectionLoops: readonly StartupSectionLoop[];
}): {
  readonly gnu_ld_script: string | null;
  readonly cargo_memory_x: string | null;
  readonly c11_startup_source: string | null;
  readonly rust_startup_source: string | null;
} => {
  const { architecture, targetLanguage, linkerFormat, facts, memoryRegions } =
    options;
  const flash = memoryRegions[0]!;
  const ram = memoryRegions.length > 1 ? memoryRegions[1]! : null;
  let dataLoop: StartupSectionLoop | null = null;
  let bssLoop: StartupSectionLoop | null = null;
  for (const l of options.sectionLoops) {
    if (l.kind === "data_copy" && dataLoop === null) dataLoop = l;
    else if (l.kind === "bss_zero" && bssLoop === null) bssLoop = l;
  }

  const emitLd = linkerFormat === "gnu_ld" || linkerFormat === "both";
  const emitMemX = linkerFormat === "cargo_memory_x" || linkerFormat === "both";
  const emitC11 = targetLanguage === "c11" || targetLanguage === "both";
  const emitRust = targetLanguage === "rust" || targetLanguage === "both";

  const stackTopExpr =
    facts.initialStackPointer !== null
      ? formatStartupHex(facts.initialStackPointer)
      : "ORIGIN(RAM) + LENGTH(RAM)";

  const gnuLd = emitLd
    ? [
        `/* Synthesized GNU LD script (${architecture}) */`,
        `ENTRY(${architecture.startsWith("riscv") ? "_start" : "Reset_Handler"})`,
        "",
        "MEMORY",
        "{",
        `  FLASH (${flash.attributes}) : ORIGIN = ${flash.origin_address}, LENGTH = ${String(flash.length_bytes)} /* ${flash.length_basis} */`,
        ...(ram !== null
          ? [
              `  RAM   (${ram.attributes}) : ORIGIN = ${ram.origin_address}, LENGTH = ${String(ram.length_bytes)} /* ${ram.length_basis} */`,
            ]
          : []),
        "}",
        "",
        ...(ram !== null ? [`_estack = ${stackTopExpr};`, ""] : []),
        "SECTIONS",
        "{",
        "  .text : ALIGN(4)",
        "  {",
        "    KEEP(*(.isr_vector .init))",
        "    *(.text .text.*)",
        "    *(.rodata .rodata.*)",
        "    . = ALIGN(4);",
        "    _etext = .;",
        "  } > FLASH",
        ...(ram !== null
          ? [
              "",
              `  _sidata = ${dataLoop?.lma_start_address ?? "LOADADDR(.data)"};`,
              "  .data : ALIGN(4)",
              "  {",
              `    _sdata = .; /* observed: ${dataLoop?.vma_start_address ?? "unobserved"} */`,
              "    *(.data .data.*)",
              "    . = ALIGN(4);",
              `    _edata = .; /* observed: ${dataLoop?.vma_end_address ?? "unobserved"} */`,
              "  } > RAM AT> FLASH",
              "",
              "  .bss (NOLOAD) : ALIGN(4)",
              "  {",
              `    _sbss = .; /* observed: ${bssLoop?.vma_start_address ?? "unobserved"} */`,
              "    *(.bss .bss.*)",
              "    *(COMMON)",
              "    . = ALIGN(4);",
              `    _ebss = .; /* observed: ${bssLoop?.vma_end_address ?? "unobserved"} */`,
              "  } > RAM",
            ]
          : []),
        "}",
        "",
      ].join("\n")
    : null;

  const cargoMemX = emitMemX
    ? [
        `/* Synthesized Cargo no_std memory.x (${architecture}) */`,
        "MEMORY",
        "{",
        `  FLASH : ORIGIN = ${flash.origin_address}, LENGTH = ${String(flash.length_bytes)}`,
        ...(ram !== null
          ? [
              `  RAM   : ORIGIN = ${ram.origin_address}, LENGTH = ${String(ram.length_bytes)}`,
            ]
          : []),
        "}",
        ...(facts.initialStackPointer !== null
          ? [`_stack_start = ${formatStartupHex(facts.initialStackPointer)};`]
          : []),
        "",
      ].join("\n")
    : null;

  const c11Lines: string[] = [];
  if (emitC11) {
    c11Lines.push(
      "#include <stdint.h>",
      "",
      "extern uint32_t _sidata;",
      "extern uint32_t _sdata;",
      "extern uint32_t _edata;",
      "extern uint32_t _sbss;",
      "extern uint32_t _ebss;",
      "extern int main(void);",
      "",
      `void ${architecture.startsWith("riscv") ? "_start" : "Reset_Handler"}(void) {`,
    );
    if (
      facts.vtorRelocatedAddress !== null &&
      !architecture.startsWith("riscv")
    ) {
      c11Lines.push(
        `  *(volatile uint32_t *)0xE000ED08UL = ${formatStartupHex(facts.vtorRelocatedAddress)}UL; /* SCB->VTOR */`,
      );
    }
    if (
      facts.fpuAccessState !== "not_observed" &&
      !architecture.startsWith("riscv")
    ) {
      const cpMask =
        facts.fpuAccessState === "enabled_full"
          ? "0x00F00000UL"
          : "0x00500000UL";
      c11Lines.push(
        `  *(volatile uint32_t *)0xE000ED88UL |= ${cpMask}; /* SCB->CPACR CP10/CP11 */`,
      );
    }
    c11Lines.push(
      "  const uint32_t *src = &_sidata;",
      "  for (uint32_t *dst = &_sdata; dst < &_edata; ++dst) {",
      "    *dst = *src++;",
      "  }",
      "  for (uint32_t *bss = &_sbss; bss < &_ebss; ++bss) {",
      "    *bss = 0U;",
      "  }",
      "  (void)main();",
      "  for (;;) {}",
      "}",
      "",
    );
  }

  const rustLines: string[] = [];
  if (emitRust) {
    rustLines.push(
      "#![no_std]",
      "#![no_main]",
      "",
      "use core::ptr::{read_volatile, write_volatile};",
      "",
      'unsafe extern "C" {',
      "    static _sidata: u32;",
      "    static mut _sdata: u32;",
      "    static mut _edata: u32;",
      "    static mut _sbss: u32;",
      "    static mut _ebss: u32;",
      "    fn main() -> !;",
      "}",
      "",
      "#[unsafe(no_mangle)]",
      `pub unsafe extern "C" fn ${architecture.startsWith("riscv") ? "_start" : "Reset_Handler"}() -> ! {`,
    );
    if (
      facts.vtorRelocatedAddress !== null &&
      !architecture.startsWith("riscv")
    ) {
      rustLines.push(
        `    unsafe { write_volatile(0xE000_ED08 as *mut u32, ${formatStartupHex(facts.vtorRelocatedAddress)}) };`,
      );
    }
    if (
      facts.fpuAccessState !== "not_observed" &&
      !architecture.startsWith("riscv")
    ) {
      const cpMask =
        facts.fpuAccessState === "enabled_full" ? "0x00F0_0000" : "0x0050_0000";
      rustLines.push(
        "    unsafe {",
        "        let cpacr = 0xE000_ED88 as *mut u32;",
        `        write_volatile(cpacr, read_volatile(cpacr) | ${cpMask});`,
        "    }",
      );
    }
    rustLines.push(
      "    unsafe {",
      "        let mut src = core::ptr::addr_of!(_sidata);",
      "        let mut dst = core::ptr::addr_of_mut!(_sdata);",
      "        let edata = core::ptr::addr_of_mut!(_edata);",
      "        while dst < edata {",
      "            write_volatile(dst, read_volatile(src));",
      "            src = src.add(1);",
      "            dst = dst.add(1);",
      "        }",
      "        let mut bss = core::ptr::addr_of_mut!(_sbss);",
      "        let ebss = core::ptr::addr_of_mut!(_ebss);",
      "        while bss < ebss {",
      "            write_volatile(bss, 0);",
      "            bss = bss.add(1);",
      "        }",
      "        main()",
      "    }",
      "}",
      "",
    );
  }

  return {
    gnu_ld_script: gnuLd,
    cargo_memory_x: cargoMemX,
    c11_startup_source: emitC11 ? c11Lines.join("\n") : null,
    rust_startup_source: emitRust ? rustLines.join("\n") : null,
  };
};
