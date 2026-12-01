import { BoundedListCollector, boundedList } from "../boundedList.js";
import { CoverageAccumulator } from "../coverageAccumulator.js";
import { normalizedGhidraSeeds } from "../native/ghidraSeedFile.js";
import {
  decodeLimit,
  malformedInput,
  type ParseFailureError,
} from "../parseFailure.js";
import { err, ok, type Result } from "../result.js";
import {
  CALL_TARGET_SAMPLE_CALLERS_LIMIT,
  DEFAULT_CALL_TARGETS_MAX_CALL_SITES,
  DEFAULT_CALL_TARGETS_MAX_DISTINCT_TARGETS,
  DEFAULT_CALL_TARGETS_MAX_SCAN_BYTES,
  DEFAULT_CALL_TARGETS_MAX_TARGETS,
  formatCallTargetHex,
  type FirmwareCallSiteSample,
  type FirmwareCallTargetArchitecture,
  type FirmwareCallTargetIsaMode,
  type FirmwareCallTargets,
  type FirmwareSubroutineTarget,
} from "./firmwareCallTargets.js";
import {
  decodePrologueAt,
  disassembleCallTargetStreamSteps,
  maxCallTargetArchAddress,
  minimumCallTargetAlignment,
  primaryTargetIsaMode,
  type DecodedPrologueInfo,
} from "./firmwareCallTargetsDecoders.js";

export type FirmwareCallTargetsParseError =
  | ParseFailureError<"malformed">
  | ParseFailureError<"limit">;

export interface ParseFirmwareCallTargetsOptions {
  readonly artifact: {
    readonly path: string;
    readonly sha256: string;
    readonly bytes: number;
  };
  readonly architecture: FirmwareCallTargetArchitecture;
  readonly baseAddressHex: string;
  readonly scanOffset: number;
  readonly maxScanBytes?: number;
  readonly maxTargets?: number;
  readonly maxCallSites?: number;
  readonly includeUncalledPrologues?: boolean;
  readonly inImageOnly?: boolean;
  readonly maxDistinctTargets?: number;
  readonly scanBytes: Buffer;
}

interface TargetAccumulator {
  readonly targetAddress: bigint;
  // not-an-allowance: total incoming direct call instructions targeting this address
  incomingCallCount: number;
  isaMode: FirmwareCallTargetIsaMode;
  prologue: DecodedPrologueInfo | null;
  readonly callers: BoundedListCollector<string>;
}

const mergeTargetIsaMode = (
  existing: FirmwareCallTargetIsaMode,
  next: "thumb" | "arm" | "standard",
): FirmwareCallTargetIsaMode => (existing === next ? existing : "mixed");

export function* parseFirmwareCallTargetsSteps(
  options: ParseFirmwareCallTargetsOptions,
): Generator<
  "step",
  Result<FirmwareCallTargets, FirmwareCallTargetsParseError>,
  void
> {
  const {
    artifact,
    architecture,
    baseAddressHex,
    scanOffset,
    maxScanBytes = DEFAULT_CALL_TARGETS_MAX_SCAN_BYTES,
    maxTargets = DEFAULT_CALL_TARGETS_MAX_TARGETS,
    maxCallSites = DEFAULT_CALL_TARGETS_MAX_CALL_SITES,
    includeUncalledPrologues = false,
    inImageOnly = false,
    maxDistinctTargets = DEFAULT_CALL_TARGETS_MAX_DISTINCT_TARGETS,
    scanBytes,
  } = options;

  if (!/^0x[0-9a-fA-F]{1,16}$/u.test(baseAddressHex)) {
    return err(
      malformedInput(
        "firmware-call-targets",
        `Invalid base_address: ${baseAddressHex}`,
      ),
    );
  }
  const baseAddress = BigInt(baseAddressHex);
  const maxAddr = maxCallTargetArchAddress(architecture);
  const minAlign = minimumCallTargetAlignment(architecture);
  if (baseAddress > maxAddr) {
    return err(
      malformedInput(
        "firmware-call-targets",
        `base_address (${baseAddressHex}) exceeds the ${architecture} address space.`,
      ),
    );
  }
  if (baseAddress % BigInt(minAlign) !== 0n) {
    return err(
      malformedInput(
        "firmware-call-targets",
        `base_address (${baseAddressHex}) must be ${String(minAlign)}-byte aligned for ${architecture}.`,
      ),
    );
  }
  if (scanOffset % minAlign !== 0) {
    return err(
      malformedInput(
        "firmware-call-targets",
        `scan_offset (${String(scanOffset)}) must be ${String(minAlign)}-byte aligned for ${architecture}.`,
      ),
    );
  }

  const scanStartAddress = baseAddress + BigInt(scanOffset);
  if (scanStartAddress > maxAddr) {
    return err(
      malformedInput(
        "firmware-call-targets",
        `base_address + scan_offset overflows the ${architecture} address space.`,
      ),
    );
  }

  const boundedSlice =
    scanBytes.length > maxScanBytes
      ? scanBytes.subarray(0, maxScanBytes)
      : scanBytes;
  if (boundedSlice.length < minAlign) {
    return err(
      malformedInput(
        "firmware-call-targets",
        `Firmware slice (${String(boundedSlice.length)} byte(s)) is smaller than one ${String(minAlign)}-byte ${architecture} instruction.`,
      ),
    );
  }

  const imageStart = baseAddress;
  const imageEnd = baseAddress + BigInt(artifact.bytes);
  const windowStart = scanStartAddress;
  const primaryMode = primaryTargetIsaMode(architecture);

  const byTarget = new Map<bigint, TargetAccumulator>();
  const callSiteCollector = new BoundedListCollector<FirmwareCallSiteSample>(
    maxCallSites,
  );
  const halfwordBitsetWords = Math.ceil((boundedSlice.length >>> 1) / 32);
  const linearPrologueBits = new Uint32Array(halfwordBitsetWords);
  // not-an-allowance: count of prologues observed along the linear instruction walk
  let linearPrologueCount = 0;
  // not-an-allowance: count of direct calls decoded in the scanned stream
  let totalCalls = 0;
  // not-an-allowance: count of direct calls targeting mapped artifact bytes
  let inImageCalls = 0;
  // not-an-allowance: count of direct calls targeting outside mapped artifact bytes
  let outOfImageCalls = 0;
  // not-an-allowance: count of distinct targets exceeding max_distinct_targets
  let distinctOverflowRequired = 0;

  const isAddressInImage = (addr: bigint): boolean =>
    addr >= imageStart && addr < imageEnd;

  const fileOffsetForAddress = (addr: bigint): number | null =>
    isAddressInImage(addr) ? Number(addr - imageStart) : null;

  const decoded = yield* disassembleCallTargetStreamSteps({
    architecture,
    bytes: boundedSlice,
    scanOffset,
    scanStartAddress,
    onCall: (call) => {
      if (distinctOverflowRequired > 0) return;
      totalCalls += 1;
      const inImage = isAddressInImage(call.targetAddress);
      if (inImage) inImageCalls += 1;
      else outOfImageCalls += 1;

      if (!inImageOnly || inImage) {
        callSiteCollector.push({
          caller_file_offset: call.callerFileOffset,
          caller_address: formatCallTargetHex(call.callerAddress),
          mnemonic: call.mnemonic,
          target_address: formatCallTargetHex(call.targetAddress),
          target_file_offset: fileOffsetForAddress(call.targetAddress),
          target_isa_mode: call.targetIsaMode,
          in_image: inImage,
        });
      }

      let acc = byTarget.get(call.targetAddress);
      if (acc === undefined) {
        if (byTarget.size >= maxDistinctTargets) {
          distinctOverflowRequired = byTarget.size + 1;
          return;
        }
        acc = {
          targetAddress: call.targetAddress,
          incomingCallCount: 0,
          isaMode: call.targetIsaMode,
          prologue: null,
          callers: new BoundedListCollector<string>(
            CALL_TARGET_SAMPLE_CALLERS_LIMIT,
          ),
        };
        byTarget.set(call.targetAddress, acc);
      } else {
        acc.isaMode = mergeTargetIsaMode(acc.isaMode, call.targetIsaMode);
      }
      acc.incomingCallCount += 1;
      acc.callers.push(formatCallTargetHex(call.callerAddress));
    },
    onPrologue: (relOffset, address, prologue) => {
      if (distinctOverflowRequired > 0) return;
      const hwIdx = relOffset >>> 1;
      const wordIdx = hwIdx >>> 5;
      const bitMask = 1 << (hwIdx & 31);
      if ((linearPrologueBits[wordIdx]! & bitMask) === 0) {
        linearPrologueBits[wordIdx]! |= bitMask;
        linearPrologueCount += 1;
      }
      const existing = byTarget.get(address);
      if (existing !== undefined) {
        existing.prologue ??= prologue;
        return;
      }
      if (!includeUncalledPrologues) return;
      if (byTarget.size >= maxDistinctTargets) {
        distinctOverflowRequired = byTarget.size + 1;
        return;
      }
      byTarget.set(address, {
        targetAddress: address,
        incomingCallCount: 0,
        isaMode: primaryMode,
        prologue,
        callers: new BoundedListCollector<string>(
          CALL_TARGET_SAMPLE_CALLERS_LIMIT,
        ),
      });
    },
  });

  if (distinctOverflowRequired > 0) {
    return err(
      decodeLimit(
        "firmware-call-targets",
        `Firmware stream exceeded max_distinct_targets (${String(maxDistinctTargets)}).`,
        {
          name: "max_distinct_targets",
          maximum: maxDistinctTargets,
          required: distinctOverflowRequired,
        },
      ),
    );
  }

  const windowEnd = scanStartAddress + BigInt(decoded.consumedBytes);
  const usableWindowBytes = decoded.consumedBytes;

  let distinctCalledTargets = 0;
  let prologueConfirmedCalledTargets = 0;
  let calledLinearPrologues = 0;
  let mixedInterworkingTargets = 0;

  let inspectIdx = 0;
  for (const acc of byTarget.values()) {
    inspectIdx += 1;
    if (inspectIdx % 16_384 === 0) yield "step";
    const inWindow =
      acc.targetAddress >= windowStart && acc.targetAddress < windowEnd;
    if (inWindow && acc.incomingCallCount > 0) {
      const rel = Number(acc.targetAddress - windowStart);
      if ((rel & 1) === 0) {
        const hwIdx = rel >>> 1;
        if ((linearPrologueBits[hwIdx >>> 5]! & (1 << (hwIdx & 31))) !== 0) {
          calledLinearPrologues += 1;
        }
      }
    }
    if (acc.prologue === null && inWindow) {
      const rel = Number(acc.targetAddress - windowStart);
      if (acc.isaMode === primaryMode) {
        acc.prologue = decodePrologueAt(
          boundedSlice,
          rel,
          usableWindowBytes,
          architecture,
        );
      } else if (
        architecture === "arm-thumb" &&
        acc.isaMode === "arm" &&
        (rel & 3) === 0
      ) {
        acc.prologue = decodePrologueAt(
          boundedSlice,
          rel,
          usableWindowBytes,
          "arm-a32",
        );
      } else if (
        architecture === "arm-a32" &&
        acc.isaMode === "thumb" &&
        (rel & 1) === 0
      ) {
        acc.prologue = decodePrologueAt(
          boundedSlice,
          rel,
          usableWindowBytes,
          "arm-thumb",
        );
      }
    }

    if (acc.incomingCallCount > 0) {
      distinctCalledTargets += 1;
      if (acc.prologue !== null) prologueConfirmedCalledTargets += 1;
    }
    if (acc.isaMode !== primaryMode) {
      mixedInterworkingTargets += 1;
    }
  }
  const uncalledPrologueSites = Math.max(
    0,
    linearPrologueCount - calledLinearPrologues,
  );

  const eligible: TargetAccumulator[] = [];
  for (const acc of byTarget.values()) {
    const inImage = isAddressInImage(acc.targetAddress);
    if (inImageOnly && !inImage) continue;
    if (!includeUncalledPrologues && acc.incomingCallCount === 0) continue;
    eligible.push(acc);
  }

  eligible.sort((a, b) => {
    const aPro = a.prologue !== null ? 1 : 0;
    const bPro = b.prologue !== null ? 1 : 0;
    if (a.incomingCallCount > 0 !== b.incomingCallCount > 0) {
      return a.incomingCallCount > 0 ? -1 : 1;
    }
    if (bPro !== aPro) return bPro - aPro;
    if (b.incomingCallCount !== a.incomingCallCount) {
      return b.incomingCallCount - a.incomingCallCount;
    }
    return a.targetAddress < b.targetAddress
      ? -1
      : a.targetAddress > b.targetAddress
        ? 1
        : 0;
  });

  const boundedTargets = boundedList(eligible, maxTargets);
  const targets: FirmwareSubroutineTarget[] = boundedTargets.items.map(
    (acc, idx) => {
      const inImage = isAddressInImage(acc.targetAddress);
      const inScannedWindow =
        acc.targetAddress >= windowStart && acc.targetAddress < windowEnd;
      const callerList = acc.callers.toList();
      const canEmitSeed = inImage && acc.isaMode === primaryMode;
      const seedLine = canEmitSeed
        ? normalizedGhidraSeeds([
            { address: acc.targetAddress, kind: "function" },
          ]).trimEnd()
        : null;
      return {
        rank: idx + 1,
        target_address: formatCallTargetHex(acc.targetAddress),
        target_file_offset: fileOffsetForAddress(acc.targetAddress),
        in_image: inImage,
        in_scanned_window: inScannedWindow,
        target_isa_mode: acc.isaMode,
        incoming_call_count: acc.incomingCallCount,
        has_prologue: acc.prologue !== null,
        prologue_kind: acc.prologue?.kind ?? null,
        prologue_mnemonic: acc.prologue?.mnemonic ?? null,
        sample_caller_addresses: [...callerList.items],
        omitted_caller_addresses: callerList.omitted,
        ghidra_seed_line: seedLine,
      };
    },
  );

  const callSitesList = callSiteCollector.toList();
  const anomalies: string[] = [];
  const limitations: string[] = [];

  if (outOfImageCalls > 0) {
    anomalies.push(
      `${String(outOfImageCalls)} direct call instruction(s) target addresses outside the mapped artifact span [${formatCallTargetHex(imageStart)}, ${formatCallTargetHex(imageEnd)}); verify base_address or external ROM/flash segments.`,
    );
  }
  if (mixedInterworkingTargets > 0) {
    anomalies.push(
      `${String(mixedInterworkingTargets)} target(s) use cross-mode ARM/Thumb interworking (BLX); ghidra_seed_line is omitted for cross-mode targets because REA_GHIDRA_SEED_FILE disassembles in the program's default ISA state.`,
    );
  }
  if (decoded.picPcMaterializationsSkipped > 0) {
    anomalies.push(
      `Skipped ${String(decoded.picPcMaterializationsSkipped)} MIPS 'bal .+8' PC-materialization instruction(s) so position-independent address calculations are not miscounted as subroutine entries.`,
    );
  }

  const availableFromOffset = Math.max(0, artifact.bytes - scanOffset);
  const coverageAcc = new CoverageAccumulator().recordComplete();
  if (decoded.consumedBytes < availableFromOffset) {
    const afterOffset = scanOffset + decoded.consumedBytes;
    const reason = decoded.stoppedByAddressEnd
      ? `Scanned ${String(decoded.consumedBytes)} bytes (${String(decoded.decodedInstructions)} instructions); later bytes would cross the end of the ${architecture} address space.`
      : boundedSlice.length < availableFromOffset &&
          decoded.consumedBytes === boundedSlice.length
        ? `Scanned ${String(decoded.consumedBytes)} bytes up to max_scan_bytes; ${String(availableFromOffset - decoded.consumedBytes)} trailing byte(s) past offset ${String(afterOffset)} were not disassembled.`
        : `Scanned ${String(decoded.consumedBytes)} bytes; ${String(availableFromOffset - decoded.consumedBytes)} trailing byte(s) past offset ${String(afterOffset)} do not form a complete ${architecture} instruction.`;
    coverageAcc.recordOmission(reason);
    limitations.push(reason);
  }
  if (boundedTargets.omitted > 0) {
    const msg = `Retained ${String(targets.length)} ranked subroutine target(s) up to max_targets; ${String(boundedTargets.omitted)} lower-ranked target(s) in the scanned window were omitted.`;
    coverageAcc.recordOmission(msg);
    limitations.push(msg);
  }
  if (callSitesList.omitted > 0) {
    const msg = `Retained ${String(callSitesList.items.length)} call-site sample(s) up to max_call_sites; ${String(callSitesList.omitted)} additional call site(s) were omitted from call_sites while still counted in target incoming_call_count.`;
    coverageAcc.recordOmission(msg);
    limitations.push(msg);
  }
  limitations.push(
    "Linear call-target and prologue disassembly does not follow indirect register calls (BLX Rm, BLR, JALR), jump tables, or tail-call branches (B, J), and embedded constant pools in code sections can synthesize coincidental direct-call encodings when they lack prologue confirmation.",
  );

  return ok({
    artifact,
    architecture,
    base_address: formatCallTargetHex(baseAddress),
    scan_offset: scanOffset,
    scan_start_address: formatCallTargetHex(scanStartAddress),
    include_uncalled_prologues: includeUncalledPrologues,
    in_image_only: inImageOnly,
    decoded_instructions: decoded.decodedInstructions,
    scan_file_range: {
      start: scanOffset,
      end: scanOffset + decoded.consumedBytes,
    },
    coverage: {
      status: coverageAcc.finalizeKnown(),
      examined_bytes: decoded.consumedBytes,
      available_from_offset_bytes: availableFromOffset,
    },
    counts: {
      total_call_instructions: totalCalls,
      in_image_call_instructions: inImageCalls,
      out_of_image_call_instructions: outOfImageCalls,
      distinct_called_targets: distinctCalledTargets,
      prologue_confirmed_called_targets: prologueConfirmedCalledTargets,
      uncalled_prologue_sites: uncalledPrologueSites,
      pic_pc_materializations_skipped: decoded.picPcMaterializationsSkipped,
      eligible_targets: eligible.length,
      omitted_targets: boundedTargets.omitted,
      omitted_call_sites: callSitesList.omitted,
    },
    targets,
    call_sites: [...callSitesList.items],
    anomalies,
    limitations,
  });
}

export const parseFirmwareCallTargets = (
  options: ParseFirmwareCallTargetsOptions,
): Result<FirmwareCallTargets, FirmwareCallTargetsParseError> => {
  const steps = parseFirmwareCallTargetsSteps(options);
  let next = steps.next();
  while (!next.done) next = steps.next();
  return next.value;
};
