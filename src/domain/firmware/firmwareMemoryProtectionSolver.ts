import { byteToHex } from "../../kernel/byteToHex.js";
import { decodeLimit, type ParseFailureError } from "../parseFailure.js";
import { err, ok, type Result } from "../result.js";
import {
  FIRMWARE_MEMORY_PROTECTION_FORMAT,
  type AccessPermissionSummary,
  type MemoryAttributeKind,
  type MemoryProtectionAnomaly,
  type MemoryProtectionArchitecture,
  type MemoryProtectionRegion,
  type MemoryProtectionTargetLanguage,
  type MpuArchitectureVariant,
  type MpuControllerState,
  type PmpAddressingMode,
  type ProtectionMechanism,
} from "./firmwareMemoryProtection.js";
import {
  matchCoveredPeripherals,
  type ParsedSvdMemoryProtectionCatalog,
} from "./firmwareMemoryProtectionCatalog.js";
import type {
  ArmMpuRegWriteEvent,
  DecodedMemoryProtectionStream,
  RiscvPmpCsrWriteEvent,
} from "./firmwareMemoryProtectionDecoders.js";

const formatHex32 = (value: number | bigint): string => {
  const u = Number(BigInt(value) & 0xffff_ffffn) >>> 0;
  return `0x${byteToHex((u >>> 24) & 0xff)}${byteToHex((u >>> 16) & 0xff)}${byteToHex((u >>> 8) & 0xff)}${byteToHex(u & 0xff)}`;
};

const formatHexAddress = (value: bigint, minHexDigits = 8): string => {
  const raw = (value < 0n ? 0n : value).toString(16);
  const padded =
    raw.length >= minHexDigits
      ? raw
      : `${"0".repeat(minHexDigits - raw.length)}${raw}`;
  return `0x${padded}`;
};

const summarizePerm = (
  r: boolean,
  w: boolean,
  x: boolean,
): AccessPermissionSummary => {
  if (r && w && x) return "rwx";
  if (!r && w && x) return "wx";
  if (r && !w && x) return "rx";
  if (r && w && !x) return "rw";
  if (!r && w && !x) return "wo";
  if (r && !w && !x) return "ro";
  return "none";
};

const decodePmsav7Ap = (
  ap: number,
  xn: boolean,
): {
  readonly priv: AccessPermissionSummary;
  readonly unpriv: AccessPermissionSummary;
  readonly readable: boolean;
  readonly writable: boolean;
  readonly executable: boolean;
} => {
  let privR = false;
  let privW = false;
  let unprivR = false;
  let unprivW = false;
  switch (ap & 0x7) {
    case 0b001:
      privR = true;
      privW = true;
      break;
    case 0b010:
      privR = true;
      privW = true;
      unprivR = true;
      break;
    case 0b011:
      privR = true;
      privW = true;
      unprivR = true;
      unprivW = true;
      break;
    case 0b101:
      privR = true;
      break;
    case 0b110:
    case 0b111:
      privR = true;
      unprivR = true;
      break;
    default:
      break;
  }
  const privX = !xn && privR;
  const unprivX = !xn && unprivR;
  return {
    priv: summarizePerm(privR, privW, privX),
    unpriv: summarizePerm(unprivR, unprivW, unprivX),
    readable: privR || unprivR,
    writable: privW || unprivW,
    executable: privX || unprivX,
  };
};

const decodePmsav7MemoryAttr = (
  tex: number,
  c: boolean,
  b: boolean,
  s: boolean,
): MemoryAttributeKind => {
  if (tex === 0) {
    if (!c && !b) return "strongly_ordered";
    if (!c && b) return "device_shared";
    if (c && !b) return "normal_write_through";
    return "normal_write_back_no_alloc";
  }
  if (tex === 1) {
    if (!c && !b) return "normal_non_cacheable";
    if (c && b) return "normal_write_back_rw_alloc";
  }
  if (tex === 2 && !c && !b) {
    return s ? "device_shared" : "device_non_shared";
  }
  if ((tex & 0x4) !== 0) return "normal_cacheable";
  return "custom";
};

const decodePmsav8Ap = (
  ap: number,
  xn: boolean,
): {
  readonly priv: AccessPermissionSummary;
  readonly unpriv: AccessPermissionSummary;
  readonly readable: boolean;
  readonly writable: boolean;
  readonly executable: boolean;
} => {
  const privR = true;
  const privW = (ap & 0x2) === 0;
  const unprivR = (ap & 0x1) !== 0;
  const unprivW = ap === 0b01;
  const privX = !xn;
  const unprivX = !xn && unprivR;
  return {
    priv: summarizePerm(privR, privW, privX),
    unpriv: summarizePerm(unprivR, unprivW, unprivX),
    readable: privR || unprivR,
    writable: privW || unprivW,
    executable: privX || unprivX,
  };
};

const decodeMairByte = (attrByte: number): MemoryAttributeKind => {
  const b = attrByte & 0xff;
  if (b === 0x00) return "strongly_ordered";
  if ((b & 0xf0) === 0x00) return "device_non_shared";
  if (b === 0x44) return "normal_non_cacheable";
  if ((b & 0xf0) === 0xa0 || (b & 0xf0) === 0xb0) {
    return "normal_write_through";
  }
  if ((b & 0xf0) === 0xf0 || (b & 0xf0) === 0xe0) {
    return "normal_write_back_rw_alloc";
  }
  return "normal_cacheable";
};

interface ArmRegionSlot {
  rbar: number;
  rasrOrRlar: number;
  isNonSecure: boolean;
  configuredAt: bigint;
}

const inferArmMpuVariant = (
  requested: MpuArchitectureVariant,
  events: readonly ArmMpuRegWriteEvent[],
): {
  readonly variant: "armv7m_pmsav7" | "armv8m_pmsav8";
  readonly autoNote: string | null;
} => {
  if (requested === "armv7m_pmsav7" || requested === "armv8m_pmsav8") {
    return { variant: requested, autoNote: null };
  }
  const hasMairOrNs = events.some(
    (e) => e.isNonSecureAlias || e.mpuOffset === 0x30 || e.mpuOffset === 0x34,
  );
  if (hasMairOrNs) {
    return {
      variant: "armv8m_pmsav8",
      autoNote:
        "Auto-selected ARMv8-M PMSAv8 layout from observed MPU_MAIR0/MPU_MAIR1 or Non-Secure MPU alias writes.",
    };
  }
  const hasV7ValidBit = events.some(
    (e) =>
      (e.mpuOffset === 0x0c ||
        e.mpuOffset === 0x14 ||
        e.mpuOffset === 0x1c ||
        e.mpuOffset === 0x24) &&
      e.value !== null &&
      (e.value & 0x10) !== 0,
  );
  return {
    variant: "armv7m_pmsav7",
    autoNote: hasV7ValidBit
      ? "Auto-selected ARMv7-M PMSAv7 layout from observed RBAR.VALID inline region selection."
      : events.length > 0
        ? "Defaulted to ARMv7-M PMSAv7 layout because no ARMv8-M MAIR0/MAIR1 writes were observed; pass mpu_architecture_variant: 'armv8m_pmsav8' to force PMSAv8 RBAR/RLAR decoding."
        : null,
  };
};

const solveArmMpu = (
  events: readonly ArmMpuRegWriteEvent[],
  requestedVariant: MpuArchitectureVariant,
  barriers: DecodedMemoryProtectionStream["barriers"],
  svdCatalog: ParsedSvdMemoryProtectionCatalog | null,
): {
  readonly resolvedMechanism: ProtectionMechanism | null;
  readonly controllerState: MpuControllerState;
  readonly regions: readonly MemoryProtectionRegion[];
  readonly anomalies: readonly MemoryProtectionAnomaly[];
  readonly limitations: readonly string[];
} => {
  const { variant, autoNote } = inferArmMpuVariant(requestedVariant, events);
  const limitations: string[] = [];
  if (autoNote !== null) limitations.push(autoNote);

  let ctrlValue: number | null = null;
  let currentRnr = 0;
  let mair0: number | null = null;
  let mair1: number | null = null;
  let sawNs = false;
  const slots = new Map<string, ArmRegionSlot>();

  const applyReg = (prev: number, ev: ArmMpuRegWriteEvent): number =>
    ev.value !== null
      ? ev.value >>> 0
      : ((prev & ~ev.clearMask) | ev.setMask) >>> 0;

  const pendingRbar = new Map<string, { rbar: number; at: bigint }>();

  for (const ev of events) {
    if (ev.isNonSecureAlias) sawNs = true;
    const nsPrefix = ev.isNonSecureAlias ? "ns:" : "s:";
    if (ev.mpuOffset === 0x04) {
      ctrlValue = applyReg(ctrlValue ?? 0, ev);
    } else if (ev.mpuOffset === 0x08) {
      currentRnr = applyReg(currentRnr, ev) & 0xff;
    } else if (ev.mpuOffset === 0x30) {
      mair0 = applyReg(mair0 ?? 0, ev);
    } else if (ev.mpuOffset === 0x34) {
      mair1 = applyReg(mair1 ?? 0, ev);
    } else if (
      ev.mpuOffset === 0x0c ||
      ev.mpuOffset === 0x14 ||
      ev.mpuOffset === 0x1c ||
      ev.mpuOffset === 0x24
    ) {
      const aliasStep = (ev.mpuOffset - 0x0c) >>> 3;
      const rbar = applyReg(0, ev);
      const regionIdx =
        variant === "armv7m_pmsav7" && (rbar & 0x10) !== 0
          ? rbar & 0xf
          : aliasStep === 0
            ? currentRnr
            : (currentRnr & ~0x3) + aliasStep;
      const key = `${nsPrefix}${String(regionIdx)}`;
      pendingRbar.set(key, { rbar, at: ev.insnAddress });
      const existing = slots.get(key);
      if (existing !== undefined) {
        slots.set(key, { ...existing, rbar, configuredAt: ev.insnAddress });
      }
    } else if (
      ev.mpuOffset === 0x10 ||
      ev.mpuOffset === 0x18 ||
      ev.mpuOffset === 0x20 ||
      ev.mpuOffset === 0x28
    ) {
      const aliasStep = (ev.mpuOffset - 0x10) >>> 3;
      let regionIdx =
        aliasStep === 0 ? currentRnr : (currentRnr & ~0x3) + aliasStep;
      // On ARMv7-M, a preceding RBAR with VALID=1 updates RNR[3:0] in hardware.
      if (variant === "armv7m_pmsav7" && aliasStep === 0) {
        for (let cand = 0; cand < 16; cand += 1) {
          const p = pendingRbar.get(`${nsPrefix}${String(cand)}`);
          if (
            p !== undefined &&
            (p.rbar & 0x10) !== 0 &&
            (p.rbar & 0xf) === cand
          ) {
            regionIdx = cand;
            currentRnr = cand;
          }
        }
      }
      const key = `${nsPrefix}${String(regionIdx)}`;
      const rbarEntry = pendingRbar.get(key);
      const prevSlot = slots.get(key);
      const nextSecond = applyReg(prevSlot?.rasrOrRlar ?? 0, ev);
      slots.set(key, {
        rbar: rbarEntry?.rbar ?? prevSlot?.rbar ?? 0,
        rasrOrRlar: nextSecond,
        isNonSecure: ev.isNonSecureAlias,
        configuredAt: ev.insnAddress,
      });
      pendingRbar.delete(key);
    }
  }

  const regions: MemoryProtectionRegion[] = [];
  const anomalies: MemoryProtectionAnomaly[] = [];

  const sortedEntries = [...slots.entries()].sort((a, b) => {
    const idxA = Number(a[0].split(":")[1]);
    const idxB = Number(b[0].split(":")[1]);
    return idxA - idxB;
  });

  for (const [key, slot] of sortedEntries) {
    const regionIndex = Number(key.split(":")[1]);
    const mechanism: ProtectionMechanism =
      variant === "armv7m_pmsav7"
        ? "armv7m_mpu"
        : slot.isNonSecure
          ? "armv8m_mpu_ns"
          : "armv8m_mpu";

    if (variant === "armv7m_pmsav7") {
      const rasr = slot.rasrOrRlar >>> 0;
      const rbar = slot.rbar >>> 0;
      const enabled = (rasr & 0x1) !== 0;
      const sizeField = (rasr >>> 1) & 0x1f;
      const sizeBytes = 1n << BigInt(sizeField + 1);
      const baseAddr = BigInt(rbar & 0xffff_ffe0);
      const endInclusive = baseAddr + sizeBytes - 1n;
      const srd = (rasr >>> 8) & 0xff;
      const bBit = ((rasr >>> 16) & 1) === 1;
      const cBit = ((rasr >>> 17) & 1) === 1;
      const sBit = ((rasr >>> 18) & 1) === 1;
      const tex = (rasr >>> 19) & 0x7;
      const ap = (rasr >>> 24) & 0x7;
      const xn = ((rasr >>> 28) & 1) === 1;

      const perms = decodePmsav7Ap(ap, xn);
      const memAttr = decodePmsav7MemoryAttr(tex, cBit, bBit, sBit);
      const covered = matchCoveredPeripherals(
        baseAddr,
        endInclusive,
        false,
        svdCatalog,
      );

      regions.push({
        region_index: regionIndex,
        mechanism,
        enabled,
        locked: false,
        addressing_mode: null,
        base_address: formatHexAddress(baseAddr, 8),
        end_address_inclusive: formatHexAddress(
          endInclusive > 0xffff_ffffn ? 0xffff_ffffn : endInclusive,
          8,
        ),
        size_bytes: sizeBytes.toString(10),
        subregion_disable_mask: `0x${byteToHex(srd)}`,
        privileged_permissions: perms.priv,
        unprivileged_permissions: perms.unpriv,
        readable: perms.readable,
        writable: perms.writable,
        executable: perms.executable,
        shareable: sBit,
        memory_attribute: memAttr,
        raw_registers: {
          RBAR: formatHex32(rbar),
          RASR: formatHex32(rasr),
        },
        covered_peripherals: [...covered],
        configured_at_address: formatHexAddress(slot.configuredAt, 8),
      });

      if (enabled && sizeField < 4) {
        anomalies.push({
          kind: "invalid_mpu_region_size",
          severity: "high",
          region_indices: [regionIndex],
          instruction_address: formatHexAddress(slot.configuredAt, 8),
          summary: `ARMv7-M MPU region ${String(regionIndex)} sets RASR.SIZE=${String(sizeField)} (< 4, below the 32-byte architectural minimum), which triggers unpredictable behavior.`,
        });
      }
      if (enabled && sizeField >= 4 && (baseAddr & (sizeBytes - 1n)) !== 0n) {
        anomalies.push({
          kind: "unaligned_mpu_region_base",
          severity: "high",
          region_indices: [regionIndex],
          instruction_address: formatHexAddress(slot.configuredAt, 8),
          summary: `ARMv7-M MPU region ${String(regionIndex)} base ${formatHexAddress(baseAddr, 8)} is not aligned to its ${sizeBytes.toString(10)}-byte region size.`,
        });
      }
      if (enabled && perms.writable && perms.executable) {
        anomalies.push({
          kind: "writable_and_executable_region",
          severity: "high",
          region_indices: [regionIndex],
          instruction_address: formatHexAddress(slot.configuredAt, 8),
          summary: `W^X violation on ARMv7-M MPU region ${String(regionIndex)} (${formatHexAddress(baseAddr, 8)}..${formatHexAddress(endInclusive > 0xffff_ffffn ? 0xffff_ffffn : endInclusive, 8)}): region is writable and XN=0 (executable).`,
        });
      }
    } else {
      const rbar = slot.rbar >>> 0;
      const rlar = slot.rasrOrRlar >>> 0;
      const enabled = (rlar & 0x1) !== 0;
      const baseAddr = BigInt(rbar & 0xffff_ffe0);
      const limitInclusive = BigInt(((rlar & 0xffff_ffe0) | 0x1f) >>> 0);
      const sizeBytes =
        limitInclusive >= baseAddr ? limitInclusive - baseAddr + 1n : 0n;
      const sh = (rbar >>> 3) & 0x3;
      const ap = (rbar >>> 1) & 0x3;
      const xn = (rbar & 0x1) === 1;
      const attrIdx = (rlar >>> 1) & 0x7;
      const mairWord = attrIdx < 4 ? (mair0 ?? 0) : (mair1 ?? 0);
      const mairByte = (mairWord >>> ((attrIdx & 3) * 8)) & 0xff;
      const perms = decodePmsav8Ap(ap, xn);
      const memAttr =
        mair0 === null && mair1 === null
          ? "normal_cacheable"
          : decodeMairByte(mairByte);
      const covered =
        sizeBytes > 0n
          ? matchCoveredPeripherals(baseAddr, limitInclusive, false, svdCatalog)
          : [];

      regions.push({
        region_index: regionIndex,
        mechanism,
        enabled,
        locked: false,
        addressing_mode: null,
        base_address: formatHexAddress(baseAddr, 8),
        end_address_inclusive: formatHexAddress(limitInclusive, 8),
        size_bytes: sizeBytes.toString(10),
        subregion_disable_mask: null,
        privileged_permissions: perms.priv,
        unprivileged_permissions: perms.unpriv,
        readable: perms.readable,
        writable: perms.writable,
        executable: perms.executable,
        shareable: sh !== 0,
        memory_attribute: memAttr,
        raw_registers: {
          RBAR: formatHex32(rbar),
          RLAR: formatHex32(rlar),
        },
        covered_peripherals: [...covered],
        configured_at_address: formatHexAddress(slot.configuredAt, 8),
      });

      if (enabled && limitInclusive < baseAddr) {
        anomalies.push({
          kind: "invalid_mpu_region_size",
          severity: "high",
          region_indices: [regionIndex],
          instruction_address: formatHexAddress(slot.configuredAt, 8),
          summary: `ARMv8-M MPU region ${String(regionIndex)} RLAR limit (${formatHexAddress(limitInclusive, 8)}) is below RBAR base (${formatHexAddress(baseAddr, 8)}).`,
        });
      }
      if (enabled && perms.writable && perms.executable) {
        anomalies.push({
          kind: "writable_and_executable_region",
          severity: "high",
          region_indices: [regionIndex],
          instruction_address: formatHexAddress(slot.configuredAt, 8),
          summary: `W^X violation on ARMv8-M MPU region ${String(regionIndex)} (${formatHexAddress(baseAddr, 8)}..${formatHexAddress(limitInclusive, 8)}): region is writable and XN=0 (executable).`,
        });
      }
    }
  }

  const enabledRegions = regions.filter(
    (r) => r.enabled && BigInt(r.size_bytes) > 0n,
  );
  for (let i = 0; i < enabledRegions.length; i += 1) {
    for (let j = i + 1; j < enabledRegions.length; j += 1) {
      const a = enabledRegions[i]!;
      const b = enabledRegions[j]!;
      if (a.mechanism !== b.mechanism) continue;
      const aStart = BigInt(a.base_address);
      const aEnd = BigInt(a.end_address_inclusive);
      const bStart = BigInt(b.base_address);
      const bEnd = BigInt(b.end_address_inclusive);
      if (aStart <= bEnd && bStart <= aEnd) {
        anomalies.push({
          kind: "overlapping_protection_regions",
          severity: variant === "armv8m_pmsav8" ? "high" : "medium",
          region_indices: [a.region_index, b.region_index],
          instruction_address: b.configured_at_address,
          summary:
            variant === "armv8m_pmsav8"
              ? `Enabled ARMv8-M PMSAv8 MPU regions ${String(a.region_index)} and ${String(b.region_index)} overlap; accesses to overlapping PMSAv8 regions fault with MemManage.`
              : `Enabled ARMv7-M PMSAv7 MPU regions ${String(a.region_index)} and ${String(b.region_index)} overlap; higher region ${String(Math.max(a.region_index, b.region_index))} overrides lower region attributes in the overlap.`,
        });
      }
    }
  }

  const mpuEnabled = ctrlValue === null ? null : (ctrlValue & 0x1) !== 0;
  if (regions.some((r) => r.enabled) && mpuEnabled !== true) {
    anomalies.push({
      kind: "disabled_mpu_with_configured_regions",
      severity: "medium",
      region_indices: regions
        .filter((r) => r.enabled)
        .map((r) => r.region_index),
      instruction_address: null,
      summary:
        "MPU regions were programmed with ENABLE=1, but no MPU_CTRL write enabling bit 0 (ENABLE) was observed in the scanned slice.",
    });
  }
  if (mpuEnabled === true && (!barriers.dsb || !barriers.isb)) {
    anomalies.push({
      kind: "missing_mpu_barrier_sequence",
      severity: "low",
      region_indices: [],
      instruction_address: null,
      summary: `MPU_CTRL.ENABLE was set without completing a DSB + ISB barrier pair (observed DSB=${String(barriers.dsb)}, ISB=${String(barriers.isb)}).`,
    });
  }

  const resolvedMechanism: ProtectionMechanism | null =
    events.length === 0
      ? null
      : variant === "armv7m_pmsav7"
        ? "armv7m_mpu"
        : sawNs
          ? "armv8m_mpu_ns"
          : "armv8m_mpu";

  return {
    resolvedMechanism,
    controllerState: {
      observed: events.length > 0,
      mechanism: resolvedMechanism,
      mpu_enabled: mpuEnabled,
      hardfault_nmi_mpu_enabled:
        ctrlValue === null ? null : (ctrlValue & 0x2) !== 0,
      privileged_background_map_enabled:
        ctrlValue === null ? null : (ctrlValue & 0x4) !== 0,
      mair0: mair0 === null ? null : formatHex32(mair0),
      mair1: mair1 === null ? null : formatHex32(mair1),
      barriers_observed: barriers,
    },
    regions,
    anomalies,
    limitations,
  };
};

const countTrailingOnes = (val: bigint, maxBits: number): number => {
  let count = 0;
  while (count < maxBits && ((val >> BigInt(count)) & 1n) === 1n) {
    count += 1;
  }
  return count;
};

const solveRiscvPmp = (
  events: readonly RiscvPmpCsrWriteEvent[],
  is64Bit: boolean,
  barriers: DecodedMemoryProtectionStream["barriers"],
  svdCatalog: ParsedSvdMemoryProtectionCatalog | null,
): {
  readonly resolvedMechanism: ProtectionMechanism | null;
  readonly controllerState: MpuControllerState;
  readonly regions: readonly MemoryProtectionRegion[];
  readonly anomalies: readonly MemoryProtectionAnomaly[];
  readonly limitations: readonly string[];
} => {
  const pmpaddr = new Map<number, { val: bigint; at: bigint }>();
  const pmpcfgByte = new Map<number, { cfg: number; at: bigint }>();
  const anomalies: MemoryProtectionAnomaly[] = [];
  const hexWidth = is64Bit ? 16 : 8;
  const addrBits = is64Bit ? 54 : 32;

  for (const ev of events) {
    if (ev.operand === null) continue;
    if (ev.csrKind === "pmpaddr") {
      const prev = pmpaddr.get(ev.csrIndex)?.val ?? 0n;
      const next =
        ev.op === "write"
          ? ev.operand
          : ev.op === "set"
            ? prev | ev.operand
            : prev & ~ev.operand;
      pmpaddr.set(ev.csrIndex, { val: next, at: ev.insnAddress });
    } else {
      if (is64Bit && (ev.csrIndex & 1) === 1) {
        anomalies.push({
          kind: "illegal_rv64_odd_pmpcfg_csr",
          severity: "high",
          region_indices: [],
          instruction_address: formatHexAddress(ev.insnAddress, hexWidth),
          summary: `CSR write to odd-numbered pmpcfg${String(ev.csrIndex)} on riscv64; RV64 packs 8 entries into even pmpcfg0/pmpcfg2 CSRs and traps on odd pmpcfg CSRs.`,
        });
        continue;
      }
      const entriesPerCsr = is64Bit ? 8 : 4;
      const baseEntry = is64Bit ? (ev.csrIndex >> 1) * 8 : ev.csrIndex * 4;
      for (let lane = 0; lane < entriesPerCsr; lane += 1) {
        const entryIdx = baseEntry + lane;
        const shift = BigInt(lane * 8);
        const opByte = Number((ev.operand >> shift) & 0xffn);
        const prevByte = pmpcfgByte.get(entryIdx)?.cfg ?? 0;
        const nextByte =
          ev.op === "write"
            ? opByte
            : ev.op === "set"
              ? (prevByte | opByte) & 0xff
              : prevByte & ~opByte & 0xff;
        if (ev.op === "write" || opByte !== 0) {
          pmpcfgByte.set(entryIdx, { cfg: nextByte, at: ev.insnAddress });
        }
      }
    }
  }

  const regions: MemoryProtectionRegion[] = [];
  const sortedIndices = [...pmpcfgByte.keys()].sort((a, b) => a - b);

  for (const idx of sortedIndices) {
    const { cfg, at } = pmpcfgByte.get(idx)!;
    const r = (cfg & 0x01) !== 0;
    const w = (cfg & 0x02) !== 0;
    const x = (cfg & 0x04) !== 0;
    const aField = (cfg >>> 3) & 0x03;
    const locked = (cfg & 0x80) !== 0;
    const mode: PmpAddressingMode =
      aField === 0
        ? "OFF"
        : aField === 1
          ? "TOR"
          : aField === 2
            ? "NA4"
            : "NAPOT";

    const addrEntry = pmpaddr.get(idx)?.val ?? 0n;
    const prevAddrEntry = idx === 0 ? 0n : (pmpaddr.get(idx - 1)?.val ?? 0n);

    if (mode === "OFF" && cfg === 0 && !pmpaddr.has(idx)) {
      continue;
    }

    let startPhys = 0n;
    let endInclusive = 0n;
    let sizeBytes = 0n;

    if (mode === "TOR") {
      startPhys = prevAddrEntry << 2n;
      const topExclusive = addrEntry << 2n;
      if (topExclusive > startPhys) {
        sizeBytes = topExclusive - startPhys;
        endInclusive = topExclusive - 1n;
      } else {
        anomalies.push({
          kind: "invalid_pmp_tor_bounds",
          severity: "medium",
          region_indices: [idx],
          instruction_address: formatHexAddress(at, hexWidth),
          summary: `RISC-V PMP entry ${String(idx)} uses TOR mode where top bound (${formatHexAddress(topExclusive, hexWidth)}) <= lower bound (${formatHexAddress(startPhys, hexWidth)}), matching zero bytes.`,
        });
      }
    } else if (mode === "NA4") {
      startPhys = addrEntry << 2n;
      sizeBytes = 4n;
      endInclusive = startPhys + 3n;
    } else if (mode === "NAPOT") {
      const ones = countTrailingOnes(addrEntry, addrBits);
      sizeBytes = 1n << BigInt(ones + 3);
      const clearLowMask = ones === 0 ? ~0n : ~((1n << BigInt(ones + 1)) - 1n);
      startPhys = (addrEntry & clearLowMask) << 2n;
      endInclusive = startPhys + sizeBytes - 1n;
    }

    const enabled = mode !== "OFF" && sizeBytes > 0n;
    const unprivPerm = summarizePerm(r, w, x);
    const privPerm: AccessPermissionSummary = locked
      ? unprivPerm
      : "rwx_mmode_bypass";

    const covered = enabled
      ? matchCoveredPeripherals(startPhys, endInclusive, true, svdCatalog)
      : [];

    regions.push({
      region_index: idx,
      mechanism: "riscv_pmp",
      enabled,
      locked,
      addressing_mode: mode,
      base_address: formatHexAddress(startPhys, hexWidth),
      end_address_inclusive: formatHexAddress(endInclusive, hexWidth),
      size_bytes: sizeBytes.toString(10),
      subregion_disable_mask: null,
      privileged_permissions: privPerm,
      unprivileged_permissions: unprivPerm,
      readable: r,
      writable: w,
      executable: x,
      shareable: null,
      memory_attribute: "pmp_physical",
      raw_registers: {
        [`pmpcfg_entry${String(idx)}`]: `0x${byteToHex(cfg)}`,
        [`pmpaddr${String(idx)}`]: formatHexAddress(addrEntry, hexWidth),
      },
      covered_peripherals: [...covered],
      configured_at_address: formatHexAddress(at, hexWidth),
    });

    if (enabled && !r && w) {
      anomalies.push({
        kind: "reserved_pmp_rw_encoding",
        severity: "high",
        region_indices: [idx],
        instruction_address: formatHexAddress(at, hexWidth),
        summary: `RISC-V PMP entry ${String(idx)} sets reserved permission combination R=0, W=1.`,
      });
    }
    if (enabled && w && x) {
      anomalies.push({
        kind: "writable_and_executable_region",
        severity: "high",
        region_indices: [idx],
        instruction_address: formatHexAddress(at, hexWidth),
        summary: `W^X violation on RISC-V PMP entry ${String(idx)} (${formatHexAddress(startPhys, hexWidth)}..${formatHexAddress(endInclusive, hexWidth)}): entry grants both W=1 and X=1.`,
      });
    }
  }

  const enabledRegions = regions.filter((r) => r.enabled);
  if (enabledRegions.length > 0 && enabledRegions.every((r) => !r.locked)) {
    anomalies.push({
      kind: "unlocked_pmp_mmode_bypass",
      severity: "low",
      region_indices: enabledRegions.map((r) => r.region_index),
      instruction_address: null,
      summary:
        "All enabled RISC-V PMP entries leave L=0 (unlocked); Machine-mode (M-mode) accesses bypass unlocked PMP entries unless S/U privilege drop occurs.",
    });
  }

  for (let i = 0; i < enabledRegions.length; i += 1) {
    for (let j = i + 1; j < enabledRegions.length; j += 1) {
      const a = enabledRegions[i]!;
      const b = enabledRegions[j]!;
      const aStart = BigInt(a.base_address);
      const aEnd = BigInt(a.end_address_inclusive);
      const bStart = BigInt(b.base_address);
      const bEnd = BigInt(b.end_address_inclusive);
      if (aStart <= bEnd && bStart <= aEnd) {
        anomalies.push({
          kind: "overlapping_protection_regions",
          severity: "medium",
          region_indices: [a.region_index, b.region_index],
          instruction_address: b.configured_at_address,
          summary: `Enabled RISC-V PMP entries ${String(a.region_index)} and ${String(b.region_index)} overlap; lower-numbered PMP entry ${String(Math.min(a.region_index, b.region_index))} takes precedence in hardware.`,
        });
      }
    }
  }

  const resolvedMechanism: ProtectionMechanism | null =
    events.length > 0 ? "riscv_pmp" : null;

  return {
    resolvedMechanism,
    controllerState: {
      observed: events.length > 0,
      mechanism: resolvedMechanism,
      mpu_enabled: events.length > 0 ? enabledRegions.length > 0 : null,
      hardfault_nmi_mpu_enabled: null,
      privileged_background_map_enabled: null,
      mair0: null,
      mair1: null,
      barriers_observed: barriers,
    },
    regions,
    anomalies,
    limitations: [],
  };
};

const buildC11SourceLines = (
  mechanism: ProtectionMechanism | null,
  controller: MpuControllerState,
  regions: readonly MemoryProtectionRegion[],
  anomalies: readonly MemoryProtectionAnomaly[],
  is64BitRiscv: boolean,
): readonly string[] => {
  const lines: string[] = [
    "/* Synthesized hardware memory protection setup (REA static lift) */",
    "#include <stdint.h>",
    "",
  ];
  for (const anomaly of anomalies) {
    lines.push(
      `/* [AUDIT:${anomaly.severity.toUpperCase()}] ${anomaly.summary} */`,
    );
  }
  if (anomalies.length > 0) lines.push("");

  if (mechanism === "riscv_pmp") {
    const wordType = is64BitRiscv ? "uint64_t" : "uint32_t";
    lines.push("void firmware_configure_memory_protection(void) {");
    for (const r of regions) {
      const addrHex =
        r.raw_registers[`pmpaddr${String(r.region_index)}`] ?? "0x0";
      const cfgHex =
        r.raw_registers[`pmpcfg_entry${String(r.region_index)}`] ?? "0x00";
      lines.push(
        `  /* PMP[${String(r.region_index)}]: ${r.addressing_mode ?? "OFF"} ${r.base_address}..${r.end_address_inclusive} priv=${r.privileged_permissions} unpriv=${r.unprivileged_permissions} locked=${String(r.locked)} */`,
      );
      lines.push(
        `  __asm__ volatile ("csrw pmpaddr${String(r.region_index)}, %0" :: "r"((${wordType})${addrHex}ULL));`,
      );
      const csrIdx = is64BitRiscv
        ? (r.region_index >> 3) * 2
        : r.region_index >> 2;
      const laneShift = (r.region_index % (is64BitRiscv ? 8 : 4)) * 8;
      lines.push(
        `  __asm__ volatile ("csrs pmpcfg${String(csrIdx)}, %0" :: "r"(((${wordType})${cfgHex}ULL) << ${String(laneShift)}));`,
      );
    }
    if (controller.barriers_observed.fence_i) {
      lines.push('  __asm__ volatile ("fence.i" ::: "memory");');
    }
    lines.push("}");
    return lines;
  }

  const mpuBase =
    mechanism === "armv8m_mpu_ns" ? "0xE002ED90UL" : "0xE000ED90UL";
  lines.push(`#define REA_MPU_BASE (${mpuBase})`);
  lines.push(
    "#define REA_MMIO32(addr) (*(volatile uint32_t *)(uintptr_t)(addr))",
  );
  lines.push("");
  lines.push("void firmware_configure_memory_protection(void) {");
  lines.push(
    "  REA_MMIO32(REA_MPU_BASE + 0x04UL) = 0x00000000UL; /* Disable MPU before reprogramming */",
  );
  if (controller.mair0 !== null) {
    lines.push(
      `  REA_MMIO32(REA_MPU_BASE + 0x30UL) = ${controller.mair0}UL; /* MPU_MAIR0 */`,
    );
  }
  if (controller.mair1 !== null) {
    lines.push(
      `  REA_MMIO32(REA_MPU_BASE + 0x34UL) = ${controller.mair1}UL; /* MPU_MAIR1 */`,
    );
  }
  for (const r of regions) {
    const rbar = r.raw_registers.RBAR ?? "0x00000000";
    const secondName = mechanism === "armv7m_mpu" ? "RASR" : "RLAR";
    const secondVal = r.raw_registers[secondName] ?? "0x00000000";
    lines.push(
      `  /* Region ${String(r.region_index)}: ${r.base_address}..${r.end_address_inclusive} (${r.size_bytes} B) priv=${r.privileged_permissions} unpriv=${r.unprivileged_permissions} attr=${r.memory_attribute} */`,
    );
    lines.push(
      `  REA_MMIO32(REA_MPU_BASE + 0x08UL) = ${String(r.region_index)}UL;`,
    );
    lines.push(`  REA_MMIO32(REA_MPU_BASE + 0x0CUL) = ${rbar}UL;`);
    lines.push(
      `  REA_MMIO32(REA_MPU_BASE + 0x10UL) = ${secondVal}UL; /* MPU_${secondName} */`,
    );
  }
  if (controller.mpu_enabled === true) {
    const ctrlBits =
      1 |
      (controller.hardfault_nmi_mpu_enabled === true ? 2 : 0) |
      (controller.privileged_background_map_enabled === true ? 4 : 0);
    lines.push(
      `  REA_MMIO32(REA_MPU_BASE + 0x04UL) = ${formatHex32(ctrlBits)}UL; /* MPU_CTRL */`,
    );
    lines.push('  __asm__ volatile ("dsb 0xF" ::: "memory");');
    lines.push('  __asm__ volatile ("isb 0xF" ::: "memory");');
  }
  lines.push("}");
  return lines;
};

const buildRustSourceLines = (
  mechanism: ProtectionMechanism | null,
  controller: MpuControllerState,
  regions: readonly MemoryProtectionRegion[],
  anomalies: readonly MemoryProtectionAnomaly[],
  is64BitRiscv: boolean,
): readonly string[] => {
  const lines: string[] = [
    "#![no_std]",
    "// Synthesized hardware memory protection module (REA static lift)",
    "",
    "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
    "pub struct ProtectionRegionSpec {",
    "    pub index: u8,",
    "    pub base_address: u64,",
    "    pub end_address_inclusive: u64,",
    "    pub readable: bool,",
    "    pub writable: bool,",
    "    pub executable: bool,",
    "    pub locked: bool,",
    "}",
    "",
  ];
  for (const anomaly of anomalies) {
    lines.push(
      `// [AUDIT:${anomaly.severity.toUpperCase()}] ${anomaly.summary}`,
    );
  }
  lines.push(
    `pub const PROTECTION_REGIONS: [ProtectionRegionSpec; ${String(regions.length)}] = [`,
  );
  for (const r of regions) {
    lines.push(
      `    ProtectionRegionSpec { index: ${String(r.region_index)}, base_address: ${r.base_address}, end_address_inclusive: ${r.end_address_inclusive}, readable: ${String(r.readable)}, writable: ${String(r.writable)}, executable: ${String(r.executable)}, locked: ${String(r.locked)} },`,
    );
  }
  lines.push("];", "");

  if (mechanism === "riscv_pmp") {
    const regTy = is64BitRiscv ? "u64" : "u32";
    lines.push("pub unsafe fn configure_memory_protection() {");
    for (const r of regions) {
      const addrHex =
        r.raw_registers[`pmpaddr${String(r.region_index)}`] ?? "0x0";
      const cfgHex =
        r.raw_registers[`pmpcfg_entry${String(r.region_index)}`] ?? "0x00";
      const csrIdx = is64BitRiscv
        ? (r.region_index >> 3) * 2
        : r.region_index >> 2;
      const laneShift = (r.region_index % (is64BitRiscv ? 8 : 4)) * 8;
      lines.push("    unsafe {");
      lines.push(
        `        core::arch::asm!("csrw pmpaddr${String(r.region_index)}, {addr}", addr = in(reg) (${addrHex}_${regTy}));`,
      );
      lines.push(
        `        core::arch::asm!("csrs pmpcfg${String(csrIdx)}, {cfg}", cfg = in(reg) ((${cfgHex}_${regTy}) << ${String(laneShift)}));`,
      );
      lines.push("    }");
    }
    lines.push("}");
    return lines;
  }

  const mpuBase =
    mechanism === "armv8m_mpu_ns" ? "0xE002_ED90usize" : "0xE000_ED90usize";
  lines.push(`const MPU_BASE: usize = ${mpuBase};`);
  lines.push("");
  lines.push("pub unsafe fn configure_memory_protection() {");
  lines.push("    unsafe {");
  lines.push(
    "        core::ptr::write_volatile((MPU_BASE + 0x04) as *mut u32, 0);",
  );
  if (controller.mair0 !== null) {
    lines.push(
      `        core::ptr::write_volatile((MPU_BASE + 0x30) as *mut u32, ${controller.mair0});`,
    );
  }
  if (controller.mair1 !== null) {
    lines.push(
      `        core::ptr::write_volatile((MPU_BASE + 0x34) as *mut u32, ${controller.mair1});`,
    );
  }
  for (const r of regions) {
    const rbar = r.raw_registers.RBAR ?? "0x00000000";
    const secondName = mechanism === "armv7m_mpu" ? "RASR" : "RLAR";
    const secondVal = r.raw_registers[secondName] ?? "0x00000000";
    lines.push(
      `        core::ptr::write_volatile((MPU_BASE + 0x08) as *mut u32, ${String(r.region_index)});`,
    );
    lines.push(
      `        core::ptr::write_volatile((MPU_BASE + 0x0C) as *mut u32, ${rbar});`,
    );
    lines.push(
      `        core::ptr::write_volatile((MPU_BASE + 0x10) as *mut u32, ${secondVal});`,
    );
  }
  if (controller.mpu_enabled === true) {
    const ctrlBits =
      1 |
      (controller.hardfault_nmi_mpu_enabled === true ? 2 : 0) |
      (controller.privileged_background_map_enabled === true ? 4 : 0);
    lines.push(
      `        core::ptr::write_volatile((MPU_BASE + 0x04) as *mut u32, ${formatHex32(ctrlBits)});`,
    );
    lines.push(
      '        core::arch::asm!("dsb sy", "isb sy", options(nostack));',
    );
  }
  lines.push("    }");
  lines.push("}");
  return lines;
};

const measureLinesUtf8 = (lines: readonly string[]): number => {
  if (lines.length === 0) return 0;
  let total = lines.length - 1;
  for (const line of lines) {
    total += Buffer.byteLength(line, "utf8");
  }
  return total;
};

export interface SolvedMemoryProtection {
  readonly resolvedMechanism: ProtectionMechanism | null;
  readonly controllerState: MpuControllerState;
  readonly regions: readonly MemoryProtectionRegion[];
  readonly anomalies: readonly MemoryProtectionAnomaly[];
  readonly c11Source: string | null;
  readonly rustSource: string | null;
  readonly limitations: readonly string[];
}

export const solveAndSynthesizeMemoryProtection = (options: {
  readonly architecture: MemoryProtectionArchitecture;
  readonly mpuVariant: MpuArchitectureVariant;
  readonly targetLanguage: MemoryProtectionTargetLanguage;
  readonly stream: DecodedMemoryProtectionStream;
  readonly svdCatalog: ParsedSvdMemoryProtectionCatalog | null;
  readonly maxItems: number;
  readonly maxRepresentationBytes: number;
}): Result<SolvedMemoryProtection, ParseFailureError<"limit">> => {
  const isRiscv =
    options.architecture === "riscv32" || options.architecture === "riscv64";
  const solved = isRiscv
    ? solveRiscvPmp(
        options.stream.events.filter(
          (e): e is RiscvPmpCsrWriteEvent => e.kind === "riscv_pmp_csr",
        ),
        options.architecture === "riscv64",
        options.stream.barriers,
        options.svdCatalog,
      )
    : solveArmMpu(
        options.stream.events.filter(
          (e): e is ArmMpuRegWriteEvent => e.kind === "arm_mpu_mmio",
        ),
        options.mpuVariant,
        options.stream.barriers,
        options.svdCatalog,
      );

  const totalItems = solved.regions.length + solved.anomalies.length;
  if (totalItems > options.maxItems) {
    return err(
      decodeLimit(
        FIRMWARE_MEMORY_PROTECTION_FORMAT,
        `Reconstructed ${String(totalItems)} memory protection regions and anomalies, exceeding max_items (${String(options.maxItems)}).`,
        {
          name: "max_items",
          maximum: options.maxItems,
          required: totalItems,
        },
      ),
    );
  }

  const emitC11 =
    options.targetLanguage === "c11" || options.targetLanguage === "both";
  const emitRust =
    options.targetLanguage === "rust" || options.targetLanguage === "both";

  const c11Lines = emitC11
    ? buildC11SourceLines(
        solved.resolvedMechanism,
        solved.controllerState,
        solved.regions,
        solved.anomalies,
        options.architecture === "riscv64",
      )
    : null;
  const rustLines = emitRust
    ? buildRustSourceLines(
        solved.resolvedMechanism,
        solved.controllerState,
        solved.regions,
        solved.anomalies,
        options.architecture === "riscv64",
      )
    : null;

  const estimatedBytes =
    (c11Lines === null ? 0 : measureLinesUtf8(c11Lines)) +
    (rustLines === null ? 0 : measureLinesUtf8(rustLines));

  if (estimatedBytes > options.maxRepresentationBytes) {
    return err(
      decodeLimit(
        FIRMWARE_MEMORY_PROTECTION_FORMAT,
        `Synthesized memory protection source requires ${String(estimatedBytes)} UTF-8 bytes, exceeding max_representation_bytes (${String(options.maxRepresentationBytes)}).`,
        {
          name: "max_representation_bytes",
          maximum: options.maxRepresentationBytes,
          required: estimatedBytes,
        },
      ),
    );
  }

  return ok({
    resolvedMechanism: solved.resolvedMechanism,
    controllerState: solved.controllerState,
    regions: solved.regions,
    anomalies: solved.anomalies,
    c11Source: c11Lines === null ? null : c11Lines.join("\n"),
    rustSource: rustLines === null ? null : rustLines.join("\n"),
    limitations: solved.limitations,
  });
};
