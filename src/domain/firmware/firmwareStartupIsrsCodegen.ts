import { Budget } from "../budget.js";
import { decodeLimit, type ParseFailureError } from "../parseFailure.js";
import { err, ok, type Result } from "../result.js";
import {
  formatHex32,
  sanitizeStartupCSymbol,
  sanitizeStartupRustSymbol,
  type FirmwareStartupIsrsReport,
  type StartupSynthesisLanguage,
  type SynthesizedIsrHandler,
} from "./firmwareStartupIsrs.js";
import type { LiftedStartupResult } from "./firmwareStartupIsrsLifters.js";
import type { FirmwareVectorTable } from "./firmwareVectorTable.js";

const alignUp = (val: number, align: number): number => {
  const rem = val % align;
  return rem === 0 ? val : val + (align - rem);
};

export const inferRamLayout = (options: {
  readonly isArm: boolean;
  readonly initialSpHex: string | null;
  readonly startup: LiftedStartupResult;
}): FirmwareStartupIsrsReport["memory_layout"] & {
  readonly flashOriginNum: number;
} => {
  const { isArm, initialSpHex, startup } = options;
  const spHex = initialSpHex ?? startup.explicitStackPointer;
  const spNum =
    spHex !== null ? Number.parseInt(spHex.slice(2), 16) >>> 0 : null;

  const sectionStarts: number[] = [];
  const sectionEnds: number[] = [];
  if (startup.dataSection !== null) {
    sectionStarts.push(
      Number.parseInt(startup.dataSection.vma_ram_start.slice(2), 16) >>> 0,
    );
    sectionEnds.push(
      Number.parseInt(startup.dataSection.vma_ram_end.slice(2), 16) >>> 0,
    );
  }
  if (startup.bssSection !== null) {
    sectionStarts.push(
      Number.parseInt(startup.bssSection.vma_ram_start.slice(2), 16) >>> 0,
    );
    sectionEnds.push(
      Number.parseInt(startup.bssSection.vma_ram_end.slice(2), 16) >>> 0,
    );
  }

  let ramOrigin: number | null = null;
  let ramMinBytes: number | null = null;
  let ramBasis: FirmwareStartupIsrsReport["memory_layout"]["ram_basis"] =
    "unknown";

  if (sectionStarts.length > 0) {
    const minSec = Math.min(...sectionStarts);
    const maxSec = Math.max(...sectionEnds);
    // Align down to 4 KiB page boundary for linker script ORIGIN
    ramOrigin = (minSec & ~0xfff) >>> 0;
    if (
      spNum !== null &&
      spNum > ramOrigin &&
      spNum - ramOrigin <= 64 * 1024 * 1024
    ) {
      ramMinBytes = Math.max(spNum - ramOrigin, maxSec - ramOrigin, 1024);
      ramBasis = "explicit_sections_and_sp";
    } else {
      ramMinBytes = Math.max(alignUp(maxSec - ramOrigin, 4096), 4096);
      ramBasis = "explicit_sections";
    }
  } else if (spNum !== null) {
    if (isArm && spNum > 0x2000_0000 && spNum <= 0x2020_0000) {
      ramOrigin = 0x2000_0000;
      ramMinBytes = spNum - 0x2000_0000;
      ramBasis = "stack_pointer_floor";
    } else if (spNum >= 0x1000) {
      const floor = ((spNum - 1) & ~0xffff) >>> 0;
      ramOrigin = floor;
      ramMinBytes = Math.max(spNum - floor, 4096);
      ramBasis = "stack_pointer_floor";
    }
  }

  return {
    flashOriginNum: 0,
    flash_origin: "0x0",
    flash_min_bytes: 1,
    initial_stack_pointer: spHex,
    global_pointer: startup.globalPointer,
    inferred_ram_origin: ramOrigin !== null ? formatHex32(ramOrigin) : null,
    inferred_ram_min_bytes: ramMinBytes,
    ram_basis: ramBasis,
    data_section: startup.dataSection,
    bss_section: startup.bssSection,
  };
};

export interface SynthesizedStartupProject {
  readonly gnuLinkerScript: string;
  readonly rustMemoryX: string;
  readonly c11StartupSource: string | null;
  readonly rustRtSource: string | null;
  readonly finalizedHandlers: readonly SynthesizedIsrHandler[];
}

/** Render `linker.ld`, `memory.x`, `startup_reconstructed.c`, and `#![no_std]` Rust runtime sources within `maxRepresentationBytes`. */
export const synthesizeStartupProjectSources = (options: {
  readonly isArm: boolean;
  readonly vectorTable: FirmwareVectorTable;
  readonly flashOriginHex: string;
  readonly flashMinBytes: number;
  readonly memoryLayout: FirmwareStartupIsrsReport["memory_layout"];
  readonly startup: LiftedStartupResult;
  readonly rawHandlers: readonly Omit<
    SynthesizedIsrHandler,
    "c11_function" | "rust_function"
  >[];
  readonly targetLanguage: StartupSynthesisLanguage;
  readonly maxRepresentationBytes: number;
}): Result<SynthesizedStartupProject, ParseFailureError<"limit">> => {
  const {
    isArm,
    vectorTable,
    flashOriginHex,
    flashMinBytes,
    memoryLayout,
    startup,
    rawHandlers,
    targetLanguage,
    maxRepresentationBytes,
  } = options;

  const emitC11 = targetLanguage === "c11" || targetLanguage === "both";
  const emitRust = targetLanguage === "rust" || targetLanguage === "both";
  const budget = new Budget(maxRepresentationBytes);

  const charge = (bytes: number): ParseFailureError<"limit"> | null => {
    if (!budget.tryCharge(bytes)) {
      return decodeLimit(
        "firmware-startup-isrs",
        `Synthesized linker scripts and startup/ISR sources exceeded max_representation_bytes (${String(maxRepresentationBytes)}).`,
        {
          name: "max_representation_bytes",
          maximum: maxRepresentationBytes,
        },
      );
    }
    return null;
  };

  const flashAlignedBytes = Math.max(alignUp(flashMinBytes, 4096), 4096);
  const ramOrigin =
    memoryLayout.inferred_ram_origin ?? (isArm ? "0x20000000" : "0x80010000");
  const ramBytes = memoryLayout.inferred_ram_min_bytes ?? 65_536;
  const ramOriginComment =
    memoryLayout.inferred_ram_origin === null
      ? " /* placeholder RAM bounds: no .data/.bss/SP RAM range observed */"
      : "";

  const linkerLines: string[] = [
    "/* Reconstructed GNU LD bare-metal linker script (REA synthesize_firmware_startup_and_isrs) */",
    `ENTRY(${isArm ? "Reset_Handler" : "_start"})`,
    "",
    "MEMORY",
    "{",
    `  FLASH (rx)  : ORIGIN = ${flashOriginHex}, LENGTH = ${String(flashAlignedBytes)}`,
    `  RAM   (rwx) : ORIGIN = ${ramOrigin}, LENGTH = ${String(ramBytes)}${ramOriginComment}`,
    "}",
    "",
    `_estack = ${memoryLayout.initial_stack_pointer ?? "ORIGIN(RAM) + LENGTH(RAM)"};`,
    ...(memoryLayout.global_pointer !== null
      ? [`PROVIDE(__global_pointer$ = ${memoryLayout.global_pointer});`]
      : []),
    "",
    "SECTIONS",
    "{",
    `  .isr_vector ${vectorTable.vector_table_address} :`,
    "  {",
    "    . = ALIGN(4);",
    "    KEEP(*(.isr_vector))",
    "    . = ALIGN(4);",
    "  } >FLASH",
    "",
    "  .text :",
    "  {",
    "    . = ALIGN(4);",
    "    *(.text .text.*)",
    "    *(.rodata .rodata.*)",
    "    . = ALIGN(4);",
    "    _etext = .;",
    "  } >FLASH",
    "",
    "  _sidata = LOADADDR(.data);",
    "  .data :",
    "  {",
    "    . = ALIGN(4);",
    "    _sdata = .;",
    "    *(.data .data.*)",
    "    . = ALIGN(4);",
    "    _edata = .;",
    "  } >RAM AT> FLASH",
    "",
    "  .bss (NOLOAD) :",
    "  {",
    "    . = ALIGN(4);",
    "    _sbss = .;",
    "    *(.bss .bss.*)",
    "    *(COMMON)",
    "    . = ALIGN(4);",
    "    _ebss = .;",
    "  } >RAM",
    "}",
  ];
  const gnuLinkerScript = linkerLines.join("\n");

  const memoryXLines: string[] = [
    `/* Reconstructed ${isArm ? "cortex-m-rt" : "riscv-rt"} memory.x layout */`,
    "MEMORY",
    "{",
    `  FLASH : ORIGIN = ${flashOriginHex}, LENGTH = ${String(flashAlignedBytes)}`,
    `  RAM   : ORIGIN = ${ramOrigin}, LENGTH = ${String(ramBytes)}${ramOriginComment}`,
    "}",
    ...(memoryLayout.initial_stack_pointer !== null
      ? [`_stack_start = ${memoryLayout.initial_stack_pointer};`]
      : []),
  ];
  const rustMemoryX = memoryXLines.join("\n");

  const baseLim = charge(gnuLinkerScript.length + rustMemoryX.length + 256);
  if (baseLim !== null) return err(baseLim);

  const finalizedHandlers: SynthesizedIsrHandler[] = [];
  const c11Chunks: string[] = [];
  const rustChunks: string[] = [];

  if (emitC11) {
    c11Chunks.push(
      "#include <stdint.h>",
      "",
      "/* Linker-provided section symbols */",
      "extern uint32_t _sidata;",
      "extern uint32_t _sdata;",
      "extern uint32_t _edata;",
      "extern uint32_t _sbss;",
      "extern uint32_t _ebss;",
      "extern uint32_t _estack;",
      "",
    );
    for (const callee of startup.bootCallees) {
      const addrSuffix = callee.target_address.slice(2);
      const fnName =
        callee.role_hint === "system_init_candidate"
          ? `system_init_${addrSuffix}`
          : callee.role_hint === "runtime_or_main_candidate"
            ? `firmware_main_${addrSuffix}`
            : `boot_helper_${addrSuffix}`;
      c11Chunks.push(
        `extern void ${fnName}(void); /* @ ${callee.target_address} */`,
      );
    }
    if (startup.bootCallees.length > 0) c11Chunks.push("");
  }

  if (emitRust) {
    rustChunks.push(
      "#![no_std]",
      "#![no_main]",
      "",
      isArm ? "use cortex_m_rt::{entry, exception};" : "use riscv_rt::entry;",
      "use core::panic::PanicInfo;",
      "",
      "#[panic_handler]",
      "fn panic(_info: &PanicInfo) -> ! {",
      "    loop { core::hint::spin_loop(); }",
      "}",
      "",
    );
    if (startup.bootCallees.length > 0) {
      rustChunks.push('unsafe extern "C" {');
      for (const callee of startup.bootCallees) {
        const addrSuffix = callee.target_address.slice(2);
        const fnName =
          callee.role_hint === "system_init_candidate"
            ? `system_init_${addrSuffix}`
            : callee.role_hint === "runtime_or_main_candidate"
              ? `firmware_main_${addrSuffix}`
              : `boot_helper_${addrSuffix}`;
        rustChunks.push(`    fn ${fnName}(); // @ ${callee.target_address}`);
      }
      rustChunks.push("}", "");
    }
    // Emit #[entry] fn main() -> !
    rustChunks.push("#[entry]", "fn main() -> ! {");
    for (const st of startup.stages) {
      if (
        st.kind === "data_section_copy" ||
        st.kind === "bss_section_zero" ||
        st.kind === "stack_pointer_init" ||
        st.kind === "global_pointer_init"
      ) {
        rustChunks.push(`    // [${st.kind}] ${st.summary}`);
      } else if (st.rust_snippet !== null) {
        rustChunks.push(`    ${st.rust_snippet}`);
      }
    }
    rustChunks.push("    loop { core::hint::spin_loop(); }", "}", "");
  }

  for (const h of rawHandlers) {
    const cName = sanitizeStartupCSymbol(
      h.handler_name,
      `ISR_${String(h.handler_index)}`,
    );
    const rName = sanitizeStartupRustSymbol(
      h.handler_name,
      `isr_${String(h.handler_index)}`,
    );

    let cFn: string | null = null;
    if (emitC11) {
      if (h.classification === "reset_entry") {
        const bodyLines: string[] = [];
        for (const st of startup.stages) {
          if (st.c11_snippet !== null) {
            bodyLines.push(`    /* @ ${st.address}: ${st.summary} */`);
            bodyLines.push(`    ${st.c11_snippet}`);
          }
        }
        if (bodyLines.length === 0) {
          bodyLines.push("    /* Startup entry body */");
        }
        bodyLines.push("    for (;;) {}");
        cFn = [
          `__attribute__((noreturn)) void ${cName}(void) {`,
          ...bodyLines,
          "}",
        ].join("\n");
      } else if (h.classification === "infinite_trap_stub") {
        cFn = [
          `__attribute__((weak)) void ${cName}(void) {`,
          `    /* Shared/default trap loop @ ${h.target_code_address} */`,
          "    for (;;) {}",
          "}",
        ].join("\n");
      } else if (h.classification === "return_stub") {
        cFn = `void ${cName}(void) { /* immediate return stub @ ${h.target_code_address} */ }`;
      } else {
        const lines: string[] = [];
        for (const op of h.mmio_operations) {
          const label =
            op.peripheral_name !== null
              ? `${op.peripheral_name}${op.register_name !== null ? `->${op.register_name}` : ""}`
              : op.address;
          if (op.direction === "write") {
            lines.push(
              `    *(volatile uint32_t *)(uintptr_t)${op.address}u = ${op.value_or_mask_hex ?? "0x1"}u; /* ${label}${op.likely_irq_ack ? " (IRQ ack)" : ""} */`,
            );
          } else if (op.direction === "rmw") {
            lines.push(
              `    *(volatile uint32_t *)(uintptr_t)${op.address}u &= ~${op.value_or_mask_hex ?? "0x1"}u; /* ${label} RMW */`,
            );
          }
        }
        for (const callee of h.callees) {
          lines.push(`    /* calls subroutine @ ${callee} */`);
        }
        if (lines.length === 0) {
          lines.push(`    /* ISR @ ${h.target_code_address} */`);
        }
        cFn = [`void ${cName}(void) {`, ...lines, "}"].join("\n");
      }
      c11Chunks.push(cFn, "");
    }

    let rFn: string | null = null;
    if (emitRust && h.classification !== "reset_entry") {
      const bodyLines: string[] = [];
      for (const op of h.mmio_operations) {
        const label =
          op.peripheral_name !== null
            ? `${op.peripheral_name}${op.register_name !== null ? `.${op.register_name}` : ""}`
            : op.address;
        if (op.direction === "write") {
          bodyLines.push(
            `    unsafe { core::ptr::write_volatile(${op.address} as *mut u32, ${op.value_or_mask_hex ?? "0x1"}); } // ${label}${op.likely_irq_ack ? " (IRQ ack)" : ""}`,
          );
        } else if (op.direction === "rmw") {
          bodyLines.push(
            `    unsafe { let v = core::ptr::read_volatile(${op.address} as *const u32); core::ptr::write_volatile(${op.address} as *mut u32, v & !${op.value_or_mask_hex ?? "0x1"}); } // ${label}`,
          );
        }
      }
      for (const callee of h.callees) {
        bodyLines.push(`    // calls subroutine @ ${callee}`);
      }
      if (h.classification === "infinite_trap_stub") {
        bodyLines.push("    loop { core::hint::spin_loop(); }");
      } else if (bodyLines.length === 0) {
        bodyLines.push(`    // ISR @ ${h.target_code_address}`);
      }

      if (h.rust_binding_kind === "cortex_m_exception") {
        const isHardFault =
          cName === "HardFault" || cName === "HardFault_Handler";
        const attrName = cName.replace(/_Handler$/u, "");
        rFn = isHardFault
          ? [
              "#[exception]",
              "unsafe fn HardFault(_ef: &cortex_m_rt::ExceptionFrame) -> ! {",
              "    loop { core::hint::spin_loop(); }",
              "}",
            ].join("\n")
          : attrName === "DefaultHandler"
            ? [
                "#[exception]",
                "unsafe fn DefaultHandler(_irqn: i16) {",
                ...bodyLines,
                "}",
              ].join("\n")
            : [
                "#[exception]",
                `fn ${attrName === "NMI" ? "NonMaskableInt" : attrName === "MemManage" ? "MemoryManagement" : attrName}() {`,
                ...bodyLines,
                "}",
              ].join("\n");
      } else if (h.rust_binding_kind === "shared_default_handler") {
        rFn = isArm
          ? [
              "#[exception]",
              "unsafe fn DefaultHandler(_irqn: i16) {",
              ...bodyLines,
              "}",
            ].join("\n")
          : [
              "#[unsafe(no_mangle)]",
              'pub unsafe extern "C" fn DefaultHandler() {',
              ...bodyLines,
              "}",
            ].join("\n");
      } else if (h.rust_binding_kind === "cortex_m_interrupt") {
        rFn = [
          "// Bind with #[pac::interrupt] when targeting a device PAC crate",
          "#[unsafe(no_mangle)]",
          `pub unsafe extern "C" fn ${rName}() {`,
          ...bodyLines,
          "}",
        ].join("\n");
      } else {
        rFn = [
          "#[unsafe(no_mangle)]",
          `pub unsafe extern "C" fn ${rName}() {`,
          ...bodyLines,
          "}",
        ].join("\n");
      }
      rustChunks.push(rFn, "");
    }

    const fnCost = (cFn?.length ?? 0) + (rFn?.length ?? 0) + 128;
    const lim = charge(fnCost);
    if (lim !== null) return err(lim);

    finalizedHandlers.push({
      ...h,
      handler_name: cName,
      c11_function: cFn,
      rust_function: rFn,
    });
  }

  // Append C11 .isr_vector array for ARM M-profile
  if (emitC11 && isArm) {
    const handlerByAddr = new Map<string, string>();
    for (const h of finalizedHandlers) {
      handlerByAddr.set(h.target_code_address, h.handler_name);
    }
    c11Chunks.push(
      '__attribute__((section(".isr_vector"), used))',
      `void (* const g_pfnVectors[${String(vectorTable.arm_entries.length)}])(void) = {`,
    );
    for (const entry of vectorTable.arm_entries) {
      if (entry.kind === "initial_stack_pointer") {
        c11Chunks.push("    (void (*)(void))(&_estack), /* 0: InitialSP */");
      } else if (entry.target_code_address !== null) {
        const sym =
          handlerByAddr.get(entry.target_code_address) ??
          `(void (*)(void))${entry.raw_word}u`;
        c11Chunks.push(
          `    ${sym}, /* ${String(entry.slot_index)}: ${entry.name ?? `IRQ_${String(entry.irq_number)}`} */`,
        );
      } else {
        c11Chunks.push(
          `    0, /* ${String(entry.slot_index)}: ${entry.status} */`,
        );
      }
    }
    c11Chunks.push("};");
  }

  const c11StartupSource = emitC11 ? c11Chunks.join("\n") : null;
  const rustRtSource = emitRust ? rustChunks.join("\n") : null;
  const totalLim = charge(
    (c11StartupSource?.length ?? 0) + (rustRtSource?.length ?? 0),
  );
  if (totalLim !== null) return err(totalLim);

  return ok({
    gnuLinkerScript,
    rustMemoryX,
    c11StartupSource,
    rustRtSource,
    finalizedHandlers,
  });
};
