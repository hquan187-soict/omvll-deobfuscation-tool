#!/usr/bin/env python3 -I
"""cfg_diff.py — ControlFlowBreaking ground truth extractor for O-MVLL v1.9.1.

Compares clean .so vs BCF-obfuscated .so to produce structured ground truth:
  - Wrapper location, size, stack-indirection mechanism
  - Clone symbol, address, fake prologue bytes/size
  - Real entry point = clone_addr + prologue_size
  - Byte-level verification: real code in clone == clean function code
  - Per-function and per-file overhead

Usage:
  python3 -I cfg_diff.py single <func_name> <clean.so> <bcf.so>
  python3 -I cfg_diff.py batch  --dir <corpus_dir> --manifest <manifest.json>

Requirements: pip install pyelftools

Version: 1.0
"""

import argparse
import json
import os
import struct
import sys

try:
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection
except ImportError:
    print("ERROR: pyelftools required.  Install:  pip install pyelftools",
          file=sys.stderr)
    sys.exit(1)


# ── ELF helpers ──────────────────────────────────────────────────────

def get_func_symbols(elf_path):
    """Return dict  name → {address, size, bind}  for every STT_FUNC."""
    syms = {}
    with open(elf_path, "rb") as f:
        elf = ELFFile(f)
        for sec in elf.iter_sections():
            if not isinstance(sec, SymbolTableSection):
                continue
            for s in sec.iter_symbols():
                if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] > 0:
                    syms[s.name] = dict(
                        address=s["st_value"],
                        size=s["st_size"],
                        bind=s["st_info"]["bind"],   # STB_GLOBAL / STB_LOCAL
                    )
    return syms


def read_vaddr(elf_path, vaddr, size):
    """Read *size* bytes from the loadable segment that covers *vaddr*."""
    with open(elf_path, "rb") as f:
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            lo = seg["p_vaddr"]
            hi = lo + seg["p_filesz"]
            if lo <= vaddr < hi:
                n = min(size, hi - vaddr)
                f.seek(seg["p_offset"] + (vaddr - lo))
                return f.read(n)
    return None


# ── ARM64 instruction decoders (little-endian) ──────────────────────

def decode_add_imm(word):
    """If *word* is  ADD Xd, Xn, #imm  return (rd, rn, imm12); else None.

    Encoding  (sf=1, op=0, S=0, shift=00):
        1 00 100010 0 imm12(12) Rn(5) Rd(5)
    Mask  0xFFC0_0000 == 0x9100_0000
    """
    if (word & 0xFFC00000) == 0x91000000:
        imm12 = (word >> 10) & 0xFFF
        rn    = (word >>  5) & 0x1F
        rd    =  word        & 0x1F
        return rd, rn, imm12
    return None


def decode_br(word):
    """If *word* is  BR Xn  return register index; else None.

    Encoding: 1101011 0000 11111 000000 Rn(5) 00000
    Fixed bits mask = 0xFFFFFC1F, expected = 0xD61F0000
    """
    if (word & 0xFFFFFC1F) == 0xD61F0000:
        return (word >> 5) & 0x1F
    return None


def decode_adr(word):
    """If *word* is  ADR Xd, <label>  return (rd, imm21_signed); else None.

    Encoding: immlo(2) 10000 immhi(19) Rd(5)
    """
    if (word & 0x1F000000) == 0x10000000:  # opc=0, op=10000
        rd    = word & 0x1F
        immlo = (word >> 29) & 0x3
        immhi = (word >>  5) & 0x7FFFF
        imm21 = (immhi << 2) | immlo
        # sign-extend from 21 bits
        if imm21 & (1 << 20):
            imm21 -= (1 << 21)
        return rd, imm21
    return None


# ── Wrapper analysis ────────────────────────────────────────────────

# Expected 8-instruction pattern (register may vary):
#   0: NOP
#   1: ADR  x8, <clone>
#   2: STR  x8, [sp, #-16]!
#   3: ADD  x8, x8, #<prologue_size>
#   4: STR  x8, [sp, #8]
#   5: LDR  x?, [sp, #8]
#   6: ADD  sp, sp, #0x10
#   7: BR   x?

WRAPPER_EXPECTED_SIZE = 0x20   # 8 × 4

def analyse_wrapper(elf_path, wrapper_addr, wrapper_size):
    """Decode the 8-instruction wrapper and return a metadata dict."""
    raw = read_vaddr(elf_path, wrapper_addr, wrapper_size)
    if raw is None or len(raw) < WRAPPER_EXPECTED_SIZE:
        return dict(error="cannot read wrapper bytes")

    words = [struct.unpack_from("<I", raw, i)[0] for i in range(0, WRAPPER_EXPECTED_SIZE, 4)]
    info = dict(
        size=wrapper_size,
        raw_hex=raw[:WRAPPER_EXPECTED_SIZE].hex(),
        instructions=[],
    )

    # ── decode each slot ──
    # slot 0: NOP (0xD503201F)
    info["nop"] = words[0] == 0xD503201F

    # slot 1: ADR
    adr = decode_adr(words[1])
    if adr:
        rd_adr, imm = adr
        # target = wrapper_addr + 4 + imm  (PC of instruction 1)
        clone_target = wrapper_addr + 4 + imm
        info["adr_target"] = f"0x{clone_target:x}"
        info["adr_reg"]    = f"x{rd_adr}"

    # slot 3: ADD #imm → prologue_size
    add = decode_add_imm(words[3])
    if add:
        rd, rn, imm12 = add
        info["prologue_size"] = imm12
        info["add_detail"]    = f"add x{rd}, x{rn}, #0x{imm12:x}"

    # slot 7: BR
    br = decode_br(words[7])
    if br is not None:
        info["br_reg"] = f"x{br}"

    # disassembly listing (hex words)
    for i, w in enumerate(words):
        info["instructions"].append(f"0x{wrapper_addr + i*4:x}: {w:08x}")

    return info


# ── Ground-truth extraction ─────────────────────────────────────────

def extract_bcf_ground_truth(func_name, clean_path, bcf_path):
    """Compare one function across clean & BCF binaries; return GT dict."""

    gt = dict(
        function=func_name,
        clean_so=os.path.basename(clean_path),
        bcf_so=os.path.basename(bcf_path),
    )

    # ── symbols ──
    clean_syms = get_func_symbols(clean_path)
    bcf_syms   = get_func_symbols(bcf_path)

    if func_name not in clean_syms:
        gt["error"] = f"'{func_name}' not found in clean .so"
        return gt
    cf = clean_syms[func_name]
    gt["clean"] = dict(address=f"0x{cf['address']:x}", size=cf["size"])

    if func_name not in bcf_syms:
        gt["error"] = f"wrapper '{func_name}' not found in BCF .so"
        return gt
    wf = bcf_syms[func_name]

    # ── find clone (local symbol with .1 suffix) ──
    clone_name = f"{func_name}.1"
    if clone_name not in bcf_syms:
        # fallback: any symbol starting with func_name that isn't the wrapper
        for n in bcf_syms:
            if n.startswith(func_name) and n != func_name:
                clone_name = n
                break
        else:
            gt["error"] = f"clone symbol not found (tried '{func_name}.1')"
            return gt

    cl = bcf_syms[clone_name]
    gt["clone"] = dict(
        symbol=clone_name,
        address=f"0x{cl['address']:x}",
        size=cl["size"],
        bind=cl["bind"],
    )

    # ── wrapper analysis ──
    winfo = analyse_wrapper(bcf_path, wf["address"], wf["size"])
    gt["wrapper"] = dict(
        address=f"0x{wf['address']:x}",
        size=wf["size"],
        bind=wf["bind"],
        mechanism="stack_indirection",
    )
    gt["wrapper"].update(winfo)

    prologue_size = winfo.get("prologue_size")
    if prologue_size is None:
        gt["error"] = "could not extract prologue_size from wrapper ADD"
        return gt

    real_entry = cl["address"] + prologue_size
    gt["real_entry"] = f"0x{real_entry:x}"

    # ── fake prologue bytes ──
    prol_bytes = read_vaddr(bcf_path, cl["address"], prologue_size)
    if prol_bytes:
        prol_words = []
        for i in range(0, len(prol_bytes), 4):
            w = struct.unpack_from("<I", prol_bytes, i)[0]
            prol_words.append(f"0x{w:08x}")
        gt["fake_prologue"] = dict(
            offset=f"0x{cl['address']:x}",
            size=prologue_size,
            bytes_hex=prol_bytes.hex(),
            words=prol_words,
        )

    # ── byte-level code comparison ──
    real_code_size = cl["size"] - prologue_size
    clean_code = read_vaddr(clean_path, cf["address"], cf["size"])
    real_code  = read_vaddr(bcf_path,  real_entry,     real_code_size)

    if clean_code and real_code:
        cmp_len = min(len(clean_code), len(real_code))
        match   = clean_code[:cmp_len] == real_code[:cmp_len]
        cmp = dict(
            clean_code_size=len(clean_code),
            real_code_size=len(real_code),
            compared_bytes=cmp_len,
            bytes_identical=match,
        )
        if not match:
            # ── classify each differing instruction ──
            bl_shifts = []
            adr_fixups = []
            reoptimised = []
            for off in range(0, cmp_len - 3, 4):
                ci = struct.unpack_from("<I", clean_code, off)[0]
                bi = struct.unpack_from("<I", real_code,  off)[0]
                if ci == bi:
                    continue
                n = off // 4
                # BL (branch-with-link): 100101 | imm26
                if (ci & 0xFC000000) == 0x94000000 and \
                   (bi & 0xFC000000) == 0x94000000:
                    delta = (bi & 0x3FFFFFF) - (ci & 0x3FFFFFF)
                    bl_shifts.append(dict(
                        insn_index=n, delta_words=delta,
                        clean=f"0x{ci:08x}", bcf=f"0x{bi:08x}"))
                # ADR / ADRP
                elif (ci & 0x1F000000) == 0x10000000 and \
                     (bi & 0x1F000000) == 0x10000000:
                    adr_fixups.append(dict(
                        insn_index=n,
                        clean=f"0x{ci:08x}", bcf=f"0x{bi:08x}"))
                else:
                    reoptimised.append(dict(
                        insn_index=n,
                        clean=f"0x{ci:08x}", bcf=f"0x{bi:08x}"))

            cmp["diff_summary"] = dict(
                total_insn_diffs=len(bl_shifts) + len(adr_fixups) + len(reoptimised),
                bl_offset_shifts=len(bl_shifts),
                adr_fixups=len(adr_fixups),
                backend_reoptimised=len(reoptimised),
            )
            if bl_shifts:
                # check if all BL shifts are the same delta
                deltas = {d["delta_words"] for d in bl_shifts}
                cmp["diff_summary"]["bl_shift_uniform"] = len(deltas) == 1
                if len(deltas) == 1:
                    d = deltas.pop()
                    cmp["diff_summary"]["bl_shift_delta"] = \
                        f"+{d} words (+{d*4} bytes = prologue_size)"
            cmp["bl_shifts"]    = bl_shifts
            cmp["adr_fixups"]   = adr_fixups
            cmp["reoptimised"]  = reoptimised
        gt["code_comparison"] = cmp
    else:
        gt["code_comparison"] = dict(error="could not read code bytes")

    # ── overhead ──
    gt["overhead"] = dict(
        wrapper_bytes=wf["size"],
        fake_prologue_bytes=prologue_size,
        total_code_added=wf["size"] + prologue_size,
        file_size_clean=os.path.getsize(clean_path),
        file_size_bcf=os.path.getsize(bcf_path),
        file_delta_bytes=os.path.getsize(bcf_path) - os.path.getsize(clean_path),
    )

    return gt


# ── Batch from manifest ─────────────────────────────────────────────

def batch_from_manifest(corpus_dir, manifest_path):
    """Process every function that has both clean and BCF variants."""
    with open(manifest_path) as f:
        manifest = json.load(f)

    results = []
    for entry in manifest["functions"]:
        fname = entry["name"]
        clean_path = bcf_path = None
        for v in entry.get("variants", []):
            so = os.path.join(corpus_dir, v["so"])
            techs = v.get("techniques", [])
            if not techs:
                clean_path = so
            elif techs == ["ControlFlowBreaking"]:
                bcf_path = so

        if not clean_path or not bcf_path:
            continue
        for p, label in [(clean_path, "clean"), (bcf_path, "bcf")]:
            if not os.path.exists(p):
                results.append(dict(function=fname,
                                    error=f"{label} file not found: {p}"))
                clean_path = bcf_path = None
                break
        if not clean_path:
            continue

        results.append(extract_bcf_ground_truth(fname, clean_path, bcf_path))

    # ── cross-function analysis ──
    prologues = set()
    for r in results:
        fp = r.get("fake_prologue", {})
        if "bytes_hex" in fp:
            prologues.add(fp["bytes_hex"])

    summary = dict(
        functions_analysed=len(results),
        all_code_matches=all(
            r.get("code_comparison", {}).get("bytes_identical", False)
            for r in results if "error" not in r
        ),
        unique_fake_prologues=len(prologues),
        prologue_is_hardcoded_template=(len(prologues) == 1),
    )

    return dict(
        tool="cfg_diff.py",
        version="1.0",
        obfuscator="O-MVLL v1.9.1  ControlFlowBreaking (default config)",
        corpus_dir=os.path.abspath(corpus_dir),
        manifest=os.path.abspath(manifest_path),
        summary=summary,
        ground_truth=results,
    )


# ── CLI ──────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(
        description="ControlFlowBreaking ground truth extractor — O-MVLL v1.9.1")
    sub = ap.add_subparsers(dest="mode")

    ps = sub.add_parser("single", help="Analyse one function")
    ps.add_argument("func_name")
    ps.add_argument("clean_so")
    ps.add_argument("bcf_so")

    pb = sub.add_parser("batch", help="Analyse all BCF variants from manifest")
    pb.add_argument("--dir",      required=True, help="corpus root directory")
    pb.add_argument("--manifest", required=True, help="manifest.json path")

    args = ap.parse_args()

    if args.mode == "single":
        gt = extract_bcf_ground_truth(args.func_name, args.clean_so, args.bcf_so)
        json.dump(gt, sys.stdout, indent=2, ensure_ascii=False)
        print()
    elif args.mode == "batch":
        out = batch_from_manifest(args.dir, args.manifest)
        json.dump(out, sys.stdout, indent=2, ensure_ascii=False)
        print()
    else:
        ap.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
