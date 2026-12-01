import { Budget } from "../budget.js";
import { decodeLimit, type ParseFailureError } from "../parseFailure.js";
import { err, ok, type Result } from "../result.js";
import {
  formatHexBig,
  sanitizeCIdentifier,
  sanitizeRustSnakeIdentifier,
  sanitizeRustTypeIdentifier,
  type FirmwareHardwareIdiomArch,
  type FirmwareTargetLanguage,
  type LiftedHardwareIdiom,
  type SynthesizedBitfield,
  type SynthesizedPeripheralBinding,
  type SynthesizedRegisterMember,
} from "./firmwareHardwareIdioms.js";
import type { RawIdiomEvent } from "./firmwareHardwareIdiomsDecoders.js";
import {
  lookupSvdHardwareAddress,
  type SvdAccessKind,
  type SvdFieldSpec,
  type SvdPeripheralSpec,
} from "./firmwareHardwareIdiomsSvd.js";

interface ArchitecturalMmioBlock {
  readonly name: string;
  readonly base: bigint;
  readonly basis: "architecture_manual" | "address_map_convention";
}

const resolveArchitecturalPeripheral = (
  arch: FirmwareHardwareIdiomArch,
  addr: bigint,
): ArchitecturalMmioBlock => {
  if (arch === "arm-thumb") {
    if (addr >= 0xe000_e010n && addr <= 0xe000_e0ffn) {
      return {
        name: "SYSTICK",
        base: 0xe000_e010n,
        basis: "architecture_manual",
      };
    }
    if (addr >= 0xe000_e100n && addr <= 0xe000_ecffn) {
      return { name: "NVIC", base: 0xe000_e100n, basis: "architecture_manual" };
    }
    if (addr >= 0xe000_ed00n && addr <= 0xe000_ed8fn) {
      return { name: "SCB", base: 0xe000_ed00n, basis: "architecture_manual" };
    }
    if (addr >= 0xe000_ed90n && addr <= 0xe000_edefn) {
      return { name: "MPU", base: 0xe000_ed90n, basis: "architecture_manual" };
    }
    if (addr >= 0xe000_1000n && addr <= 0xe000_1fffn) {
      return { name: "DWT", base: 0xe000_1000n, basis: "architecture_manual" };
    }
  }
  if (arch === "riscv32" || arch === "riscv64") {
    if (addr >= 0x0200_0000n && addr <= 0x0200_ffffn) {
      return {
        name: "CLINT",
        base: 0x0200_0000n,
        basis: "architecture_manual",
      };
    }
    if (addr >= 0x0c00_0000n && addr <= 0x0fff_ffffn) {
      const page = addr & ~0xfffn;
      return {
        name: `PLIC_${page.toString(16).toUpperCase()}`,
        base: page,
        basis: "architecture_manual",
      };
    }
  }
  const pageBase = addr & ~0x3ffn;
  return {
    name: `MMIO_${pageBase.toString(16).toUpperCase()}`,
    base: pageBase,
    basis: "address_map_convention",
  };
};

const cIntTypeForWidth = (bytes: 1 | 2 | 4 | 8): string =>
  bytes === 1
    ? "uint8_t"
    : bytes === 2
      ? "uint16_t"
      : bytes === 4
        ? "uint32_t"
        : "uint64_t";

const rustIntTypeForWidth = (bytes: 1 | 2 | 4 | 8): string =>
  bytes === 1 ? "u8" : bytes === 2 ? "u16" : bytes === 4 ? "u32" : "u64";

const decomposeMaskRuns = (
  mask: bigint,
  maxBits: number,
): readonly {
  readonly bitOffset: number;
  readonly bitWidth: number;
  readonly mask: bigint;
}[] => {
  const runs: { bitOffset: number; bitWidth: number; mask: bigint }[] = [];
  let bit = 0;
  while (bit < maxBits) {
    if (((mask >> BigInt(bit)) & 1n) === 0n) {
      bit += 1;
      continue;
    }
    const start = bit;
    while (bit < maxBits && ((mask >> BigInt(bit)) & 1n) === 1n) {
      bit += 1;
    }
    const width = bit - start;
    const subMask = ((1n << BigInt(width)) - 1n) << BigInt(start);
    runs.push({ bitOffset: start, bitWidth: width, mask: subMask });
  }
  return runs;
};

interface MutableRegisterSlot {
  readonly slotOffset: number;
  maxWidth: 1 | 2 | 4 | 8;
  readonly widths: Set<1 | 2 | 4 | 8>;
  rawName: string;
  svdAccess: SvdAccessKind | null;
  provenance: "explicit_svd" | "observed_access";
  sawRead: boolean;
  sawWrite: boolean;
  readonly svdFields: SvdFieldSpec[];
  readonly observedMasks: Set<bigint>;
}

interface MutablePeripheralGroup {
  readonly key: string;
  readonly rawName: string;
  readonly baseAddress: bigint;
  readonly basis:
    | "explicit_svd"
    | "architecture_manual"
    | "address_map_convention";
  // not-an-allowance: observed hardware idiom count per peripheral
  idiomCount: number;
  readonly slots: Map<number, MutableRegisterSlot>;
}

const intrinsicStatements = (
  arch: FirmwareHardwareIdiomArch,
  ev: Extract<RawIdiomEvent, { readonly kind: "cpu_intrinsic" }>,
): {
  readonly summary: string;
  readonly c11: string;
  readonly rust: string;
} => {
  const op = ev.operandName ?? "sysreg";
  const cOp = sanitizeCIdentifier(op, "sysreg");
  const rOp = sanitizeRustSnakeIdentifier(op, "sysreg");
  switch (ev.intrinsicId) {
    case "disable_irq":
      return {
        summary: `Disable maskable interrupts (${op})`,
        c11: "__disable_irq();",
        rust:
          arch === "riscv32" || arch === "riscv64"
            ? "unsafe { riscv::interrupt::disable(); }"
            : arch === "arm64"
              ? 'unsafe { core::arch::asm!("msr daifset, #2", options(nomem, nostack)); }'
              : "cortex_m::interrupt::disable();",
      };
    case "enable_irq":
      return {
        summary: `Enable maskable interrupts (${op})`,
        c11: "__enable_irq();",
        rust:
          arch === "riscv32" || arch === "riscv64"
            ? "unsafe { riscv::interrupt::enable(); }"
            : arch === "arm64"
              ? 'unsafe { core::arch::asm!("msr daifclr, #2", options(nomem, nostack)); }'
              : "unsafe { cortex_m::interrupt::enable(); }",
      };
    case "dsb":
      return {
        summary: "Data synchronization barrier (DSB)",
        c11: "__DSB();",
        rust:
          arch === "arm64"
            ? 'unsafe { core::arch::asm!("dsb sy", options(nostack)); }'
            : "cortex_m::asm::dsb();",
      };
    case "dmb":
      return {
        summary: "Data memory barrier (DMB)",
        c11: "__DMB();",
        rust:
          arch === "arm64"
            ? 'unsafe { core::arch::asm!("dmb sy", options(nostack)); }'
            : "cortex_m::asm::dmb();",
      };
    case "isb":
      return {
        summary: "Instruction synchronization barrier (ISB)",
        c11: "__ISB();",
        rust:
          arch === "arm64"
            ? 'unsafe { core::arch::asm!("isb", options(nostack)); }'
            : "cortex_m::asm::isb();",
      };
    case "wfi":
      return {
        summary: "Wait for interrupt low-power sleep (WFI)",
        c11: "__WFI();",
        rust:
          arch === "riscv32" || arch === "riscv64"
            ? "unsafe { riscv::asm::wfi(); }"
            : arch === "arm64"
              ? 'unsafe { core::arch::asm!("wfi", options(nomem, nostack)); }'
              : "cortex_m::asm::wfi();",
      };
    case "wfe":
      return {
        summary: "Wait for event Hint (WFE)",
        c11: "__WFE();",
        rust:
          arch === "arm64"
            ? 'unsafe { core::arch::asm!("wfe", options(nomem, nostack)); }'
            : "cortex_m::asm::wfe();",
      };
    case "fence":
      return {
        summary: "RISC-V memory/I-O ordering fence (FENCE)",
        c11: '__asm__ volatile ("fence iorw, iorw" ::: "memory");',
        rust: "core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);",
      };
    case "fence_i":
      return {
        summary: "RISC-V instruction-stream synchronization (FENCE.I)",
        c11: '__asm__ volatile ("fence.i" ::: "memory");',
        rust: 'unsafe { core::arch::asm!("fence.i", options(nostack)); }',
      };
    case "msr_sysreg": {
      const valStr =
        ev.immediateMask !== null
          ? `${formatHexBig(ev.immediateMask)}u`
          : "reg_val";
      const rVal =
        ev.immediateMask !== null ? formatHexBig(ev.immediateMask) : "reg_val";
      return {
        summary: `Write special/system register ${op}`,
        c11: `__MSR_${cOp.toUpperCase()}(${valStr});`,
        rust: `unsafe { write_sysreg_${rOp}(${rVal}); }`,
      };
    }
    case "mrs_sysreg":
      return {
        summary: `Read special/system register ${op}`,
        c11: `uint32_t ${cOp}_val = __MRS_${cOp.toUpperCase()}();`,
        rust: `let ${rOp}_val = read_sysreg_${rOp}();`,
      };
    case "csr_write": {
      const v =
        ev.immediateMask !== null ? formatHexBig(ev.immediateMask) : "csr_val";
      return {
        summary: `Write RISC-V CSR ${op}`,
        c11: `csr_write_${cOp}(${v});`,
        rust: `unsafe { csr_write_${rOp}(${v}); }`,
      };
    }
    case "csr_set": {
      const v =
        ev.immediateMask !== null ? formatHexBig(ev.immediateMask) : "csr_mask";
      return {
        summary: `Set bits in RISC-V CSR ${op}`,
        c11: `csr_set_${cOp}(${v});`,
        rust: `unsafe { csr_set_${rOp}(${v}); }`,
      };
    }
    case "csr_clear": {
      const v =
        ev.immediateMask !== null ? formatHexBig(ev.immediateMask) : "csr_mask";
      return {
        summary: `Clear bits in RISC-V CSR ${op}`,
        c11: `csr_clear_${cOp}(${v});`,
        rust: `unsafe { csr_clear_${rOp}(${v}); }`,
      };
    }
  }
};

export interface SynthesizedCodegenBundle {
  readonly peripherals: readonly SynthesizedPeripheralBinding[];
  readonly idioms: readonly LiftedHardwareIdiom[];
  readonly ghidraCTypes: string;
  readonly c11Header: string | null;
  readonly rustModule: string | null;
  readonly matchedSvdPeripherals: number;
  readonly matchedSvdBitfields: number;
}

/** Synthesize peripheral register structs, bitfield masks, and C11/Rust idiom statements within `maxRepresentationBytes`. */
export const synthesizeHardwareLanguageBindings = (options: {
  readonly architecture: FirmwareHardwareIdiomArch;
  readonly targetLanguage: FirmwareTargetLanguage;
  readonly events: readonly RawIdiomEvent[];
  readonly svdPeripherals: readonly SvdPeripheralSpec[];
  readonly maxRepresentationBytes: number;
}): Result<SynthesizedCodegenBundle, ParseFailureError<"limit">> => {
  const {
    architecture,
    targetLanguage,
    events,
    svdPeripherals,
    maxRepresentationBytes,
  } = options;
  const emitC11 = targetLanguage === "c11" || targetLanguage === "both";
  const emitRust = targetLanguage === "rust" || targetLanguage === "both";

  const repBudget = new Budget(maxRepresentationBytes);
  const chargeRep = (bytes: number): ParseFailureError<"limit"> | null => {
    if (!repBudget.tryCharge(bytes)) {
      return decodeLimit(
        "firmware-hardware-idioms",
        `Synthesized C11/Rust hardware bindings and idiom statements exceeded max_representation_bytes (${String(maxRepresentationBytes)}).`,
        {
          name: "max_representation_bytes",
          maximum: maxRepresentationBytes,
        },
      );
    }
    return null;
  };

  const groups = new Map<string, MutablePeripheralGroup>();
  const matchedSvdPeriphNames = new Set<string>();
  let matchedBitfieldCount = 0;

  const ensureSlot = (
    addr: bigint,
    widthBytes: 1 | 2 | 4 | 8,
    accessKind: "read" | "write" | "rmw",
    masks: readonly bigint[],
  ): {
    readonly group: MutablePeripheralGroup;
    readonly slot: MutableRegisterSlot;
    readonly matchedFieldNames: readonly string[];
  } => {
    const svdHit = lookupSvdHardwareAddress(svdPeripherals, addr);
    let groupKey: string;
    let group: MutablePeripheralGroup | undefined;
    let relOffset: number;

    if (svdHit !== undefined && svdHit !== null) {
      const p = svdHit.peripheral;
      matchedSvdPeriphNames.add(p.name);
      groupKey = `svd:${p.name}:${p.baseAddress.toString(16)}`;
      group = groups.get(groupKey);
      if (group === undefined) {
        group = {
          key: groupKey,
          rawName: p.name,
          baseAddress: p.baseAddress,
          basis: "explicit_svd",
          idiomCount: 0,
          slots: new Map(),
        };
        groups.set(groupKey, group);
      }
      relOffset = Number(svdHit.registerOffset);
    } else {
      const archBlock = resolveArchitecturalPeripheral(architecture, addr);
      groupKey = `arch:${archBlock.name}:${archBlock.base.toString(16)}`;
      group = groups.get(groupKey);
      if (group === undefined) {
        group = {
          key: groupKey,
          rawName: archBlock.name,
          baseAddress: archBlock.base,
          basis: archBlock.basis,
          idiomCount: 0,
          slots: new Map(),
        };
        groups.set(groupKey, group);
      }
      relOffset = Number(addr - archBlock.base);
    }

    group.idiomCount += 1;
    // Align sub-word offsets into an existing enclosing wider slot if already present, else align to widthBytes
    let slotOffset = relOffset;
    for (const [existingOff, existingSlot] of group.slots) {
      if (
        relOffset >= existingOff &&
        relOffset + widthBytes <= existingOff + existingSlot.maxWidth
      ) {
        slotOffset = existingOff;
        break;
      }
    }

    let slot = group.slots.get(slotOffset);
    if (slot === undefined) {
      const svdReg =
        svdHit !== null && svdHit.register !== undefined
          ? svdHit.register
          : undefined;
      const initWidth: 1 | 2 | 4 | 8 =
        svdReg !== undefined &&
        (svdReg.sizeBits === 8 ||
          svdReg.sizeBits === 16 ||
          svdReg.sizeBits === 32 ||
          svdReg.sizeBits === 64)
          ? ((svdReg.sizeBits >> 3) as 1 | 2 | 4 | 8)
          : widthBytes;
      slot = {
        slotOffset,
        maxWidth: initWidth > widthBytes ? initWidth : widthBytes,
        widths: new Set([widthBytes]),
        rawName:
          svdReg !== undefined
            ? svdReg.name
            : `REG_0x${slotOffset.toString(16).toUpperCase().padStart(2, "0")}`,
        svdAccess: svdReg?.access ?? null,
        provenance: svdReg !== undefined ? "explicit_svd" : "observed_access",
        sawRead: false,
        sawWrite: false,
        svdFields: svdReg !== undefined ? [...svdReg.fields] : [],
        observedMasks: new Set(),
      };
      group.slots.set(slotOffset, slot);
    } else {
      slot.widths.add(widthBytes);
      if (widthBytes > slot.maxWidth) slot.maxWidth = widthBytes;
    }

    if (accessKind === "read" || accessKind === "rmw") slot.sawRead = true;
    if (accessKind === "write" || accessKind === "rmw") slot.sawWrite = true;

    const matchedNames: string[] = [];
    for (const m of masks) {
      if (m === 0n) continue;
      slot.observedMasks.add(m);
      for (const f of slot.svdFields) {
        if ((m & f.mask) !== 0n && !matchedNames.includes(f.name)) {
          matchedNames.push(f.name);
        }
      }
    }
    matchedBitfieldCount += matchedNames.length;
    return { group, slot, matchedFieldNames: matchedNames };
  };

  // First pass: register all MMIO slots & deduplicate peripheral/register identifiers
  const eventLinks: ({
    readonly group: MutablePeripheralGroup;
    readonly slot: MutableRegisterSlot;
    readonly matchedFieldNames: readonly string[];
  } | null)[] = [];

  for (const ev of events) {
    if (ev.kind === "cpu_intrinsic") {
      eventLinks.push(null);
      continue;
    }
    if (ev.kind === "bitband_write") {
      const bitMask = 1n << BigInt(ev.bitIndex);
      eventLinks.push(ensureSlot(ev.targetAddress, 4, "rmw", [bitMask]));
      continue;
    }
    if (ev.kind === "mmio_rmw") {
      eventLinks.push(
        ensureSlot(ev.targetAddress, ev.widthBytes, "rmw", [
          ev.clearMask,
          ev.setMask,
          ev.toggleMask,
        ]),
      );
      continue;
    }
    if (ev.kind === "mmio_poll") {
      eventLinks.push(
        ensureSlot(ev.targetAddress, ev.widthBytes, "read", [ev.testMask]),
      );
      continue;
    }
    eventLinks.push(
      ensureSlot(ev.targetAddress, ev.widthBytes, ev.direction, []),
    );
  }

  // Sort peripherals by base address for deterministic output
  const sortedGroups = [...groups.values()].sort((a, b) =>
    a.baseAddress < b.baseAddress ? -1 : a.baseAddress > b.baseAddress ? 1 : 0,
  );

  const periphNamesUsed = new Set<string>();
  const periphBindings: SynthesizedPeripheralBinding[] = [];
  const cNamesByGroup = new Map<
    MutablePeripheralGroup,
    {
      readonly periphMacro: string;
      readonly rustConst: string;
      readonly regCNames: ReadonlyMap<number, string>;
      readonly regRustNames: ReadonlyMap<number, string>;
      readonly multiWidthOffsets: ReadonlySet<number>;
    }
  >();

  const ghidraTypeChunks: string[] = [
    "typedef unsigned char uint8_t;",
    "typedef unsigned short uint16_t;",
    "typedef unsigned int uint32_t;",
    "typedef unsigned long long uint64_t;",
  ];
  const c11HeaderChunks: string[] = [
    "#pragma once",
    "#include <stddef.h>",
    "#include <stdint.h>",
    "",
    "#define REA_MODIFY_REG(REG, CLEARMASK, SETMASK) ((REG) = (((REG) & ~(CLEARMASK)) | (SETMASK)))",
  ];
  const rustModuleChunks: string[] = [
    "#![allow(dead_code, non_snake_case)]",
    "// Synthesized #![no_std] Embedded Rust MMIO register bindings",
  ];

  for (const grp of sortedGroups) {
    let baseIdent = sanitizeCIdentifier(grp.rawName, "PERIPH").toUpperCase();
    let suffix = 1;
    while (periphNamesUsed.has(baseIdent)) {
      suffix += 1;
      baseIdent = `${sanitizeCIdentifier(grp.rawName, "PERIPH").toUpperCase()}_${String(suffix)}`;
    }
    periphNamesUsed.add(baseIdent);

    const cTypeName = `${baseIdent}_TypeDef`;
    const rustStructName = `${sanitizeRustTypeIdentifier(baseIdent, "Periph")}Block`;

    const sortedSlots = [...grp.slots.values()].sort(
      (a, b) => a.slotOffset - b.slotOffset,
    );
    const regCNames = new Map<number, string>();
    const regRustNames = new Map<number, string>();
    const multiWidthOffsets = new Set<number>();
    const usedRegC = new Set<string>();
    const usedRegRust = new Set<string>();

    const regMembers: SynthesizedRegisterMember[] = [];
    const ghidraFields: string[] = [];
    const c11Fields: string[] = [];
    const c11Asserts: string[] = [];
    const c11BitMacros: string[] = [];
    const rustFields: string[] = [];
    const rustAsserts: string[] = [];
    const rustAccessors: string[] = [];

    let cursorByte = 0;
    for (const slot of sortedSlots) {
      if (slot.slotOffset < cursorByte) {
        // Overlapping slot: merge into previous extent boundary skip
        continue;
      }
      if (slot.slotOffset > cursorByte) {
        const gap = slot.slotOffset - cursorByte;
        const padName = `_reserved_0x${cursorByte.toString(16)}`;
        ghidraFields.push(`  uint8_t ${padName}[${String(gap)}];`);
        c11Fields.push(`  uint8_t ${padName}[${String(gap)}];`);
        rustFields.push(`    pub ${padName}: [u8; ${String(gap)}],`);
        cursorByte = slot.slotOffset;
      }

      let regC = sanitizeCIdentifier(
        slot.rawName,
        `REG_0x${slot.slotOffset.toString(16)}`,
      );
      let rSuffix = 1;
      while (usedRegC.has(regC)) {
        rSuffix += 1;
        regC = `${sanitizeCIdentifier(slot.rawName, "REG")}_${String(rSuffix)}`;
      }
      usedRegC.add(regC);

      let regRust = sanitizeRustSnakeIdentifier(
        slot.rawName,
        `reg_0x${slot.slotOffset.toString(16)}`,
      );
      let rrSuffix = 1;
      while (usedRegRust.has(regRust)) {
        rrSuffix += 1;
        regRust = `${sanitizeRustSnakeIdentifier(slot.rawName, "reg")}_${String(rrSuffix)}`;
      }
      usedRegRust.add(regRust);

      regCNames.set(slot.slotOffset, regC);
      regRustNames.set(slot.slotOffset, regRust);

      const widthsSorted = [...slot.widths].sort((a, b) => a - b);
      const isMultiWidth = widthsSorted.length > 1;
      if (isMultiWidth) multiWidthOffsets.add(slot.slotOffset);

      const isConstRo = slot.svdAccess === "read-only" && !slot.sawWrite;
      const cQual = isConstRo ? "const volatile" : "volatile";
      const cScalar = cIntTypeForWidth(slot.maxWidth);
      const rScalar = rustIntTypeForWidth(slot.maxWidth);

      if (isMultiWidth) {
        const unionMembers = widthsSorted
          .map((w) => `${cQual} ${cIntTypeForWidth(w)} w${String(w * 8)};`)
          .join(" ");
        const ghidraUnionMembers = widthsSorted
          .map((w) => `${cIntTypeForWidth(w)} w${String(w * 8)};`)
          .join(" ");
        c11Fields.push(`  union { ${unionMembers} } ${regC};`);
        ghidraFields.push(`  union { ${ghidraUnionMembers} } ${regC};`);
      } else {
        c11Fields.push(`  ${cQual} ${cScalar} ${regC};`);
        ghidraFields.push(`  ${cScalar} ${regC};`);
      }
      rustFields.push(`    pub ${regRust}: ${rScalar},`);

      c11Asserts.push(
        `_Static_assert(offsetof(${cTypeName}, ${regC}) == 0x${slot.slotOffset.toString(16)}, "${cTypeName}.${regC} offset");`,
      );
      rustAsserts.push(
        `const _: () = assert!(core::mem::offset_of!(${rustStructName}, ${regRust}) == 0x${slot.slotOffset.toString(16)});`,
      );

      rustAccessors.push(
        `    #[inline]\n    pub unsafe fn read_${regRust}(base: *const Self) -> ${rScalar} {\n        unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*base).${regRust})) }\n    }`,
      );
      if (!isConstRo) {
        rustAccessors.push(
          `    #[inline]\n    pub unsafe fn write_${regRust}(base: *mut Self, val: ${rScalar}) {\n        unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!((*base).${regRust}), val) }\n    }`,
        );
      }

      // Synthesize bitfields (explicit SVD fields first, plus observed non-SVD masks)
      const bitfields: SynthesizedBitfield[] = [];
      const coveredMaskBits = { mask: 0n };
      for (const sf of slot.svdFields) {
        coveredMaskBits.mask |= sf.mask;
        const bfName = sanitizeCIdentifier(
          sf.name,
          `BIT_${String(sf.bitOffset)}`,
        ).toUpperCase();
        bitfields.push({
          name: bfName,
          bit_offset: sf.bitOffset,
          bit_width: sf.bitWidth,
          mask_hex: formatHexBig(sf.mask),
          provenance: "explicit_svd",
        });
        c11BitMacros.push(
          `#define ${baseIdent}_${regC.toUpperCase()}_${bfName}_Pos (${String(sf.bitOffset)}u)`,
          `#define ${baseIdent}_${regC.toUpperCase()}_${bfName}_Msk (${formatHexBig(sf.mask)}u)`,
        );
        rustAccessors.push(
          `    pub const ${regC.toUpperCase()}_${bfName}_POS: u32 = ${String(sf.bitOffset)};`,
          `    pub const ${regC.toUpperCase()}_${bfName}_MSK: ${rScalar} = ${formatHexBig(sf.mask)};`,
        );
      }

      const maxRegBits = slot.maxWidth * 8;
      const seenObsOffsets = new Set<string>();
      for (const obsMask of slot.observedMasks) {
        const uncovered = obsMask & ~coveredMaskBits.mask;
        if (uncovered === 0n) continue;
        for (const run of decomposeMaskRuns(uncovered, maxRegBits)) {
          const runKey = `${String(run.bitOffset)}:${String(run.bitWidth)}`;
          if (seenObsOffsets.has(runKey)) continue;
          seenObsOffsets.add(runKey);
          const obsName =
            run.bitWidth === 1
              ? `BIT_${String(run.bitOffset)}`
              : `BITS_${String(run.bitOffset + run.bitWidth - 1)}_${String(run.bitOffset)}`;
          bitfields.push({
            name: obsName,
            bit_offset: run.bitOffset,
            bit_width: run.bitWidth,
            mask_hex: formatHexBig(run.mask),
            provenance: "observed_mask",
          });
          c11BitMacros.push(
            `#define ${baseIdent}_${regC.toUpperCase()}_${obsName}_Msk (${formatHexBig(run.mask)}u)`,
          );
          rustAccessors.push(
            `    pub const ${regC.toUpperCase()}_${obsName}_MSK: ${rScalar} = ${formatHexBig(run.mask)};`,
          );
        }
      }

      const obsAccess: SynthesizedRegisterMember["observed_access"] =
        slot.sawRead && slot.sawWrite
          ? "read_write"
          : slot.sawRead
            ? "read_only"
            : slot.sawWrite
              ? "write_only"
              : "none";

      regMembers.push({
        name: regC,
        offset_bytes: slot.slotOffset,
        offset_hex: `0x${slot.slotOffset.toString(16)}`,
        size_bytes: slot.maxWidth,
        access_widths_bytes: widthsSorted,
        svd_access: slot.svdAccess,
        observed_access: obsAccess,
        provenance: slot.provenance,
        bitfields,
      });

      cursorByte = slot.slotOffset + slot.maxWidth;
    }

    const spanBytes = Math.max(cursorByte, 4);
    const ghidraStruct = [
      `typedef struct ${cTypeName} {`,
      ...ghidraFields,
      `} ${cTypeName};`,
    ].join("\n");

    const c11Snippet = emitC11
      ? [
          `typedef struct ${cTypeName} {`,
          ...c11Fields,
          `} ${cTypeName};`,
          ...c11Asserts,
          `#define ${baseIdent}_BASE (${formatHexBig(grp.baseAddress)}ULL)`,
          `#define ${baseIdent} ((${cTypeName} *)(uintptr_t)${baseIdent}_BASE)`,
          ...c11BitMacros,
        ].join("\n")
      : null;

    const rustPtrType =
      architecture === "arm64" || architecture === "riscv64"
        ? "usize"
        : "usize";
    const rustSnippet = emitRust
      ? [
          "#[repr(C)]",
          `pub struct ${rustStructName} {`,
          ...rustFields,
          "}",
          ...rustAsserts,
          `pub const ${baseIdent}_BASE: ${rustPtrType} = ${formatHexBig(grp.baseAddress)};`,
          `pub const ${baseIdent}: *mut ${rustStructName} = ${baseIdent}_BASE as *mut ${rustStructName};`,
          `impl ${rustStructName} {`,
          ...rustAccessors,
          "}",
        ].join("\n")
      : null;

    const cost =
      ghidraStruct.length +
      (c11Snippet?.length ?? 0) +
      (rustSnippet?.length ?? 0) +
      regMembers.length * 96;
    const limitErr = chargeRep(cost);
    if (limitErr !== null) return err(limitErr);

    ghidraTypeChunks.push("", ghidraStruct);
    if (c11Snippet !== null) c11HeaderChunks.push("", c11Snippet);
    if (rustSnippet !== null) rustModuleChunks.push("", rustSnippet);

    cNamesByGroup.set(grp, {
      periphMacro: baseIdent,
      rustConst: baseIdent,
      regCNames,
      regRustNames,
      multiWidthOffsets,
    });

    periphBindings.push({
      peripheral_name: baseIdent,
      c_type_name: cTypeName,
      rust_struct_name: rustStructName,
      base_address: formatHexBig(grp.baseAddress),
      span_bytes: spanBytes,
      attribution_basis: grp.basis,
      observed_idiom_count: grp.idiomCount,
      registers: regMembers,
      ghidra_c_struct: ghidraStruct,
      c11_binding: c11Snippet,
      rust_binding: rustSnippet,
    });
  }

  const formatMaskC11 = (
    baseIdent: string,
    regC: string,
    slot: MutableRegisterSlot,
    mask: bigint,
  ): string => {
    const exact = slot.svdFields.find((f) => f.mask === mask);
    if (exact !== undefined) {
      const bf = sanitizeCIdentifier(
        exact.name,
        `BIT_${String(exact.bitOffset)}`,
      ).toUpperCase();
      return `${baseIdent}_${regC.toUpperCase()}_${bf}_Msk`;
    }
    return `${formatHexBig(mask)}u`;
  };

  const formatMaskRust = (
    rStruct: string,
    regC: string,
    slot: MutableRegisterSlot,
    mask: bigint,
  ): string => {
    const exact = slot.svdFields.find((f) => f.mask === mask);
    if (exact !== undefined) {
      const bf = sanitizeCIdentifier(
        exact.name,
        `BIT_${String(exact.bitOffset)}`,
      ).toUpperCase();
      return `${rStruct}::${regC.toUpperCase()}_${bf}_MSK`;
    }
    return formatHexBig(mask);
  };

  // Second pass: emit lifted idioms in source offset order
  const liftedIdioms: LiftedHardwareIdiom[] = [];
  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i]!;
    if (ev.kind === "cpu_intrinsic") {
      const intr = intrinsicStatements(architecture, ev);
      const cStmt = emitC11 ? intr.c11 : null;
      const rStmt = emitRust ? intr.rust : null;
      const lim = chargeRep((cStmt?.length ?? 0) + (rStmt?.length ?? 0) + 128);
      if (lim !== null) return err(lim);
      liftedIdioms.push({
        idiom_index: i,
        kind: "cpu_control_intrinsic",
        confidence: ev.confidence,
        start_file_offset: ev.startOffset,
        end_file_offset: ev.endOffset,
        start_address: formatHexBig(ev.startAddress),
        instruction_mnemonics: [...ev.mnemonics],
        target_peripheral: null,
        target_register: null,
        target_address: null,
        access_width_bytes: null,
        operation_summary: intr.summary,
        bitmask_hex:
          ev.immediateMask !== null ? formatHexBig(ev.immediateMask) : null,
        matched_bitfields: [],
        c11_statement: cStmt,
        rust_statement: rStmt,
      });
      continue;
    }

    const link = eventLinks[i]!;
    const naming = cNamesByGroup.get(link.group)!;
    const regC = naming.regCNames.get(link.slot.slotOffset)!;
    const regR = naming.regRustNames.get(link.slot.slotOffset)!;
    const isMulti = naming.multiWidthOffsets.has(link.slot.slotOffset);
    const widthBytes: 1 | 2 | 4 | 8 =
      ev.kind === "bitband_write" ? 4 : ev.widthBytes;
    const cFieldExpr = isMulti
      ? `${naming.periphMacro}->${regC}.w${String(widthBytes * 8)}`
      : `${naming.periphMacro}->${regC}`;
    const rStruct = periphBindings.find(
      (b) => b.peripheral_name === naming.periphMacro,
    )!.rust_struct_name;

    if (ev.kind === "bitband_write") {
      const bitMask = 1n << BigInt(ev.bitIndex);
      const maskHex = formatHexBig(bitMask);
      const symC = formatMaskC11(naming.periphMacro, regC, link.slot, bitMask);
      const symR = formatMaskRust(rStruct, regC, link.slot, bitMask);
      const cBitExpr = symC.endsWith("_Msk")
        ? symC
        : `(1u << ${String(ev.bitIndex)})`;
      const rBitExpr = symR.endsWith("_MSK")
        ? symR
        : `(1 << ${String(ev.bitIndex)})`;
      const summary =
        ev.bitValue === 1
          ? `Atomic Cortex-M bit-band set bit ${String(ev.bitIndex)} of ${naming.periphMacro}.${regC} via alias ${formatHexBig(ev.aliasAddress)}`
          : ev.bitValue === 0
            ? `Atomic Cortex-M bit-band clear bit ${String(ev.bitIndex)} of ${naming.periphMacro}.${regC} via alias ${formatHexBig(ev.aliasAddress)}`
            : `Atomic Cortex-M bit-band write bit ${String(ev.bitIndex)} of ${naming.periphMacro}.${regC} via alias ${formatHexBig(ev.aliasAddress)}`;
      const cStmt = emitC11
        ? ev.bitValue === 1
          ? `${cFieldExpr} |= ${cBitExpr}; /* bit-band ${formatHexBig(ev.aliasAddress)} */`
          : ev.bitValue === 0
            ? `${cFieldExpr} &= ~${cBitExpr}; /* bit-band ${formatHexBig(ev.aliasAddress)} */`
            : `*(volatile uint32_t *)(uintptr_t)${formatHexBig(ev.aliasAddress)}u = bit_val;`
        : null;
      const rStmt = emitRust
        ? ev.bitValue === 1
          ? `unsafe { ${rStruct}::write_${regR}(${naming.rustConst}, ${rStruct}::read_${regR}(${naming.rustConst}) | ${rBitExpr}); }`
          : ev.bitValue === 0
            ? `unsafe { ${rStruct}::write_${regR}(${naming.rustConst}, ${rStruct}::read_${regR}(${naming.rustConst}) & !${rBitExpr}); }`
            : `unsafe { core::ptr::write_volatile(${formatHexBig(ev.aliasAddress)} as *mut u32, bit_val); }`
        : null;
      const lim = chargeRep((cStmt?.length ?? 0) + (rStmt?.length ?? 0) + 160);
      if (lim !== null) return err(lim);
      liftedIdioms.push({
        idiom_index: i,
        kind: "cortex_m_bitband_write",
        confidence: ev.confidence,
        start_file_offset: ev.startOffset,
        end_file_offset: ev.endOffset,
        start_address: formatHexBig(ev.startAddress),
        instruction_mnemonics: [...ev.mnemonics],
        target_peripheral: naming.periphMacro,
        target_register: regC,
        target_address: formatHexBig(ev.targetAddress),
        access_width_bytes: 4,
        operation_summary: summary,
        bitmask_hex: maskHex,
        matched_bitfields: [...link.matchedFieldNames],
        c11_statement: cStmt,
        rust_statement: rStmt,
      });
      continue;
    }

    if (ev.kind === "mmio_rmw") {
      const combinedMask = ev.clearMask | ev.setMask | ev.toggleMask;
      let cStmt: string | null = null;
      let rStmt: string | null = null;
      let summary: string;

      if (ev.toggleMask !== 0n && ev.clearMask === 0n && ev.setMask === 0n) {
        const m = formatHexBig(ev.toggleMask);
        const mc = formatMaskC11(
          naming.periphMacro,
          regC,
          link.slot,
          ev.toggleMask,
        );
        const mr = formatMaskRust(rStruct, regC, link.slot, ev.toggleMask);
        summary = `Toggle bitmask ${m} on ${naming.periphMacro}.${regC}`;
        if (emitC11) cStmt = `${cFieldExpr} ^= ${mc};`;
        if (emitRust) {
          rStmt = `unsafe { ${rStruct}::write_${regR}(${naming.rustConst}, ${rStruct}::read_${regR}(${naming.rustConst}) ^ ${mr}); }`;
        }
      } else if (ev.setMask !== 0n && ev.clearMask === 0n) {
        const m = formatHexBig(ev.setMask);
        const mc = formatMaskC11(
          naming.periphMacro,
          regC,
          link.slot,
          ev.setMask,
        );
        const mr = formatMaskRust(rStruct, regC, link.slot, ev.setMask);
        summary = `Set bitmask ${m} on ${naming.periphMacro}.${regC}`;
        if (emitC11) cStmt = `${cFieldExpr} |= ${mc};`;
        if (emitRust) {
          rStmt = `unsafe { ${rStruct}::write_${regR}(${naming.rustConst}, ${rStruct}::read_${regR}(${naming.rustConst}) | ${mr}); }`;
        }
      } else if (ev.clearMask !== 0n && ev.setMask === 0n) {
        const m = formatHexBig(ev.clearMask);
        const mc = formatMaskC11(
          naming.periphMacro,
          regC,
          link.slot,
          ev.clearMask,
        );
        const mr = formatMaskRust(rStruct, regC, link.slot, ev.clearMask);
        summary = `Clear bitmask ${m} on ${naming.periphMacro}.${regC}`;
        if (emitC11) cStmt = `${cFieldExpr} &= ~${mc};`;
        if (emitRust) {
          rStmt = `unsafe { ${rStruct}::write_${regR}(${naming.rustConst}, ${rStruct}::read_${regR}(${naming.rustConst}) & !${mr}); }`;
        }
      } else {
        const cm = formatHexBig(ev.clearMask);
        const sm = formatHexBig(ev.setMask);
        const cmC = formatMaskC11(
          naming.periphMacro,
          regC,
          link.slot,
          ev.clearMask,
        );
        const smC = formatMaskC11(
          naming.periphMacro,
          regC,
          link.slot,
          ev.setMask,
        );
        const cmR = formatMaskRust(rStruct, regC, link.slot, ev.clearMask);
        const smR = formatMaskRust(rStruct, regC, link.slot, ev.setMask);
        summary = `Read-modify-write ${naming.periphMacro}.${regC} (clear ${cm}, set ${sm})`;
        if (emitC11) cStmt = `REA_MODIFY_REG(${cFieldExpr}, ${cmC}, ${smC});`;
        if (emitRust) {
          rStmt = `unsafe { ${rStruct}::write_${regR}(${naming.rustConst}, (${rStruct}::read_${regR}(${naming.rustConst}) & !${cmR}) | ${smR}); }`;
        }
      }
      const lim = chargeRep((cStmt?.length ?? 0) + (rStmt?.length ?? 0) + 160);
      if (lim !== null) return err(lim);
      liftedIdioms.push({
        idiom_index: i,
        kind: "mmio_read_modify_write",
        confidence: ev.confidence,
        start_file_offset: ev.startOffset,
        end_file_offset: ev.endOffset,
        start_address: formatHexBig(ev.startAddress),
        instruction_mnemonics: [...ev.mnemonics],
        target_peripheral: naming.periphMacro,
        target_register: regC,
        target_address: formatHexBig(ev.targetAddress),
        access_width_bytes: ev.widthBytes,
        operation_summary: summary,
        bitmask_hex: formatHexBig(combinedMask),
        matched_bitfields: [...link.matchedFieldNames],
        c11_statement: cStmt,
        rust_statement: rStmt,
      });
      continue;
    }

    if (ev.kind === "mmio_poll") {
      const m = formatHexBig(ev.testMask);
      const mc = formatMaskC11(
        naming.periphMacro,
        regC,
        link.slot,
        ev.testMask,
      );
      const mr = formatMaskRust(rStruct, regC, link.slot, ev.testMask);
      const condC = ev.waitUntilSet ? "== 0u" : "!= 0u";
      const condR = ev.waitUntilSet ? "== 0" : "!= 0";
      const summary = ev.waitUntilSet
        ? `Poll ${naming.periphMacro}.${regC} until bitmask ${m} becomes non-zero`
        : `Poll ${naming.periphMacro}.${regC} until bitmask ${m} clears to zero`;
      const cStmt = emitC11
        ? `while ((${cFieldExpr} & ${mc}) ${condC}) { /* hardware status spin */ }`
        : null;
      const rStmt = emitRust
        ? `while (unsafe { ${rStruct}::read_${regR}(${naming.rustConst}) } & ${mr}) ${condR} { core::hint::spin_loop(); }`
        : null;
      const lim = chargeRep((cStmt?.length ?? 0) + (rStmt?.length ?? 0) + 160);
      if (lim !== null) return err(lim);
      liftedIdioms.push({
        idiom_index: i,
        kind: "mmio_status_poll_loop",
        confidence: ev.confidence,
        start_file_offset: ev.startOffset,
        end_file_offset: ev.endOffset,
        start_address: formatHexBig(ev.startAddress),
        instruction_mnemonics: [...ev.mnemonics],
        target_peripheral: naming.periphMacro,
        target_register: regC,
        target_address: formatHexBig(ev.targetAddress),
        access_width_bytes: ev.widthBytes,
        operation_summary: summary,
        bitmask_hex: m,
        matched_bitfields: [...link.matchedFieldNames],
        c11_statement: cStmt,
        rust_statement: rStmt,
      });
      continue;
    }

    // Standalone mmio_access
    const isRead = ev.direction === "read";
    const valC =
      ev.writeConstant !== null
        ? `${formatHexBig(ev.writeConstant)}u`
        : "reg_val";
    const valR =
      ev.writeConstant !== null ? formatHexBig(ev.writeConstant) : "reg_val";
    const cStmt = emitC11
      ? isRead
        ? `${cIntTypeForWidth(ev.widthBytes)} val_${String(i)} = ${cFieldExpr};`
        : `${cFieldExpr} = ${valC};`
      : null;
    const rStmt = emitRust
      ? isRead
        ? `let val_${String(i)} = unsafe { ${rStruct}::read_${regR}(${naming.rustConst}) };`
        : `unsafe { ${rStruct}::write_${regR}(${naming.rustConst}, ${valR}); }`
      : null;
    const lim = chargeRep((cStmt?.length ?? 0) + (rStmt?.length ?? 0) + 140);
    if (lim !== null) return err(lim);
    liftedIdioms.push({
      idiom_index: i,
      kind: "mmio_register_access",
      confidence: ev.confidence,
      start_file_offset: ev.startOffset,
      end_file_offset: ev.endOffset,
      start_address: formatHexBig(ev.startAddress),
      instruction_mnemonics: [...ev.mnemonics],
      target_peripheral: naming.periphMacro,
      target_register: regC,
      target_address: formatHexBig(ev.targetAddress),
      access_width_bytes: ev.widthBytes,
      operation_summary: isRead
        ? `Volatile ${String(ev.widthBytes * 8)}-bit MMIO read from ${naming.periphMacro}.${regC}`
        : `Volatile ${String(ev.widthBytes * 8)}-bit MMIO write to ${naming.periphMacro}.${regC}`,
      bitmask_hex: null,
      matched_bitfields: [],
      c11_statement: cStmt,
      rust_statement: rStmt,
    });
  }

  if (liftedIdioms.length > 0) {
    if (emitC11) {
      c11HeaderChunks.push(
        "",
        "static inline void rea_lifted_hardware_sequence(void) {",
      );
      for (const idiom of liftedIdioms) {
        if (idiom.c11_statement !== null) {
          const line = `    /* @ ${idiom.start_address} */ ${idiom.c11_statement}`;
          const lim = chargeRep(line.length + 2);
          if (lim !== null) return err(lim);
          c11HeaderChunks.push(line);
        }
      }
      c11HeaderChunks.push("}");
    }
    if (emitRust) {
      rustModuleChunks.push(
        "",
        "pub unsafe fn rea_lifted_hardware_sequence() {",
      );
      for (const idiom of liftedIdioms) {
        if (idiom.rust_statement !== null) {
          const line = `    // @ ${idiom.start_address}\n    ${idiom.rust_statement}`;
          const lim = chargeRep(line.length + 2);
          if (lim !== null) return err(lim);
          rustModuleChunks.push(line);
        }
      }
      rustModuleChunks.push("}");
    }
  }

  const ghidraCTypes = ghidraTypeChunks.join("\n");
  const c11Header = emitC11 ? c11HeaderChunks.join("\n") : null;
  const rustModule = emitRust ? rustModuleChunks.join("\n") : null;
  const finalLim = chargeRep(
    ghidraCTypes.length + (c11Header?.length ?? 0) + (rustModule?.length ?? 0),
  );
  if (finalLim !== null) return err(finalLim);

  return ok({
    peripherals: periphBindings,
    idioms: liftedIdioms,
    ghidraCTypes,
    c11Header,
    rustModule,
    matchedSvdPeripherals: matchedSvdPeriphNames.size,
    matchedSvdBitfields: matchedBitfieldCount,
  });
};
