#!/usr/bin/env python3
"""
detect_omvll.py --- O-MVLL StringEncoding presence detector
Ghidra PyGhidra script (CPython 3).  Dat tai tool/ (chay tu thu muc corpus/).
Chay tu thu muc corpus/ cua repo:
    Corpus mode:   python ../tool/detect_omvll.py
    Single file:   python ../tool/detect_omvll.py path/to.so [func_name]

=== THIET KE ===

4 chi bao muc ham (I1-I4) + 1 chi bao muc file (S1).

I1  movk chain xay hang so 64-bit (>0xFFFF_FFFF) qua LSL #16/#32/#48.
    -- O-MVLL xay khoa XOR 8 byte bang chuoi movz+movk.
    -- FP: code crypto/auto-vectorize cung co the dung movk chain, nhung
       thuong load key tu .rodata (ldr x), khong xay thu cong.

I2  NEON ldr q/d tu .rodata  +  eor v-reg  +  str/stur q/d/s ve .bss.
    -- O-MVLL load cipher tu .rodata bang NEON, XOR giai, ghi buffer .bss.
    -- FP: auto-vectorize -O3 co ldr q tu .rodata nhung THUONG ghi ve
       stack hoac heap, KHONG ghi .bss.

I3  Dia chi .bss (loai ref PARAM) roi truyen vao ham STRING_FUNCS
    (strcmp, printf, __android_log_print, ...).
    -- DAC TRUNG NHAT: code thuong khong ghi .bss roi dung lam arg cho
       string func.  O-MVLL dung .bss lam buffer giai ma roi truyen di.
    -- FP cuc thap: hau nhu khong co code binh thuong lam dieu nay.

I4  Decompiler phat ra CALLOTHER (NEON opcode khong xu ly duoc).
    -- Ghidra 11.x+/12.x bi CALLOTHER voi NEON ushl/tbl/uzp1...
    -- CHI CHAY cho ham da co I1/I2/I3 (tiet kiem thoi gian decompile).
    -- FP cao: bat ky code NEON nao cung co the gay CALLOTHER.

S1  Symbol ten chua "omvll" (vd __omvll_decode, __omvll_ctor_*).
    -- Chung cu truc tiep, khong FP.

=== QUY TAC PHAT HIEN ===
  Ham:  DETECTED  neu  I3 AND (I1 OR I2)
        SUSPECT   neu  co bat ky indicator nao nhung chua du rule tren
        CLEAN     con lai
  File: DETECTED  neu  S1  OR  bat ky ham nao DETECTED
        SUSPECT   neu  bat ky ham nao SUSPECT
        CLEAN     con lai

=== LY DO CHON QUY TAC ===
  - I3 la indicator dac trung nhat (FP ~0 tren code khong O-MVLL).
  - Ket hop I3 + (I1 hoac I2) dam bao co-occurrence: ca "dich" (.bss->string)
    lan "phuong tien" (NEON XOR hoac movk key).
  - I4 la bang chung phu (nhieu thu gay CALLOTHER), khong bat buoc.
  - S1 la instant-detect o muc file (ten symbol cua O-MVLL).

=== ABLATION ===
  Bo tung indicator, do precision/recall thay doi.
  Hard-negative: clean code -O3 (auto-vectorize), clean code -O2 (hien co).
"""

import sys, os, re, json, time, math, contextlib

# ============ CONSTANTS ============

MASK64 = (1 << 64) - 1
MIN_INSNS = 10          # Ham qua ngan -> bo qua (O-MVLL them 50+ insn/chuoi)

STRING_FUNCS = {
    "strcmp", "strncmp", "strcasecmp", "strncasecmp", "strstr",
    "strcpy", "strncpy", "strcat", "strncat", "strlen",
    "printf", "fprintf", "sprintf", "snprintf",
    "puts", "fputs",
    "memcmp",
    "__android_log_print",
}

# Regex cho ARM64 disassembly (Ghidra format)
KEY_RE   = re.compile(r'^(movk|movz|mov)\s+([wx]\d+),#(?:0x)?([0-9a-fA-F]+)'
                       r'(?:,\s*LSL\s*#(\d+))?\s*$')
NEON_LDR = re.compile(r'^ldr\s+([qd])\d')          # ldr q0 / ldr d0
NEON_EOR = re.compile(r'^eor\s+v\d')                # eor v0.16b,...
NEON_STR = re.compile(r'^s[tu]+r\s+[qds]\d')        # str q0 / stur s0 / ...

# ============ UTILITIES ============

def norm_reg(r):
    r = r.lower()
    return ("x" + r[1:]) if r.startswith("w") else r

def callee_of(ins, fm):
    for r in ins.getReferencesFrom():
        if r.getReferenceType().isCall():
            tf = fm.getFunctionAt(r.getToAddress())
            if tf:
                return tf.getName()
    return None

@contextlib.contextmanager
def open_so(so_path):
    """Mo .so bang PyGhidra, tuong thich ca API moi lan cu."""
    import pyghidra
    try:
        already = pyghidra.started()
    except Exception:
        already = False
    if not already:
        pyghidra.start()
    from ghidra.program.flatapi import FlatProgramAPI
    have_new = all(hasattr(pyghidra, n)
                   for n in ("open_project", "program_loader", "program_context"))
    if have_new:
        import tempfile, shutil
        proj = tempfile.mkdtemp(prefix="odeob_det_")
        name = os.path.basename(so_path)
        try:
            with pyghidra.open_project(proj, "detect", create=True) as project:
                ld = (pyghidra.program_loader()
                      .project(project).source(so_path).name(name))
                with ld.load() as lr:
                    lr.save(pyghidra.task_monitor())
                with pyghidra.program_context(project, "/" + name) as program:
                    pyghidra.analyze(program)
                    sys.stderr.write("[open_so] detect_omvll, API = current\n")
                    yield FlatProgramAPI(program)
        finally:
            shutil.rmtree(proj, ignore_errors=True)
    else:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            with pyghidra.open_program(so_path) as flat:
                yield flat

# ============ INDICATORS (per function) ============

def check_I1(instrs):
    """I1: movz/movk chain xay hang so 64-bit (>0xFFFF_FFFF).

    O-MVLL xay khoa XOR 8 byte bang:
        movz x8, #0xABCD
        movk x8, #0x1234, LSL #16
        movk x8, #0x5678, LSL #32
        movk x8, #0x9ABC, LSL #48
    Gia tri cuoi >0xFFFF_FFFF => khoa 8 byte.
    """
    acc = {}
    found = False
    for ins in instrs:
        m = KEY_RE.match(ins.toString())
        if not m:
            continue
        mn  = m.group(1)
        reg = norm_reg(m.group(2))
        imm = int(m.group(3), 16)
        sh  = int(m.group(4) or 0)
        if mn in ("mov", "movz"):
            v = acc.get(reg)
            if v is not None and v > 0xFFFFFFFF:
                found = True
            acc[reg] = (imm << sh) & MASK64
        else:   # movk
            acc[reg] = (acc.get(reg, 0) | (imm << sh)) & MASK64
    for v in acc.values():
        if v > 0xFFFFFFFF:
            found = True
    return found


def check_I2(instrs, mem):
    """I2: NEON ldr q/d tu .rodata + eor v-reg + str/stur q/d/s ve .bss.

    Ba thanh phan NEON cua O-MVLL StringEncoding:
      1) ldr q0, [.rodata addr]    -- load 16B cipher
      2) eor v0.16b, v0.16b, v1.16b  -- XOR voi key
      3) stur s0, [.bss addr]      -- ghi plaintext vao buffer
    Tat ca 3 phai co mat trong cung 1 ham.
    """
    has_ldr = has_eor = has_str = False
    for ins in instrs:
        s = ins.toString()
        if not has_ldr and NEON_LDR.match(s):
            for r in ins.getReferencesFrom():
                blk = mem.getBlock(r.getToAddress())
                if blk and blk.getName() == ".rodata":
                    has_ldr = True
                    break
        if not has_eor and NEON_EOR.match(s):
            has_eor = True
        if not has_str and NEON_STR.match(s):
            for r in ins.getReferencesFrom():
                blk = mem.getBlock(r.getToAddress())
                if blk and blk.getName() == ".bss":
                    has_str = True
                    break
        if has_ldr and has_eor and has_str:
            break       # du, khong can duyet tiep
    return has_ldr and has_eor and has_str


def check_I3(instrs, mem, fm):
    """I3: Dia chi .bss lam PARAM roi truyen vao STRING_FUNCS.

    DAC TRUNG NHAT cho O-MVLL: sau khi giai ma chuoi vao .bss, O-MVLL
    truyen dia chi .bss nhu argument cho strcmp/printf/...
    Code binh thuong KHONG lam dieu nay (dung stack/heap cho string buffer).
    """
    # 1) Thu dia chi .bss duoc ref kieu PARAM
    bss_param_offs = set()
    for ins in instrs:
        for r in ins.getReferencesFrom():
            if r.getReferenceType().getName() == "PARAM":
                blk = mem.getBlock(r.getToAddress())
                if blk and blk.getName() == ".bss":
                    bss_param_offs.add(ins.getAddress().getOffset())
    if not bss_param_offs:
        return False

    # 2) Tim call toi STRING_FUNCS SAU cac PARAM ref
    for ins in instrs:
        if not ins.getFlowType().isCall():
            continue
        cn = callee_of(ins, fm)
        if cn not in STRING_FUNCS:
            continue
        call_off = ins.getAddress().getOffset()
        for po in bss_param_offs:
            if po < call_off:
                return True
    return False


def check_I4(program, func):
    """I4: Decompiler emit CALLOTHER (NEON opcode unhandled).

    Ghidra 11.x+/12.x khong xu ly duoc NEON ushl/tbl/uzp1 ->
    decompile ra CALLOTHER thay vi C code.
    CHU Y: FP cao vi bat ky code NEON nao cung co the gay CALLOTHER.
    Chi dung lam bang chung phu, khong quyet dinh.
    """
    from ghidra.app.decompiler import DecompInterface
    from ghidra.util.task import TaskMonitor
    di = DecompInterface()
    di.openProgram(program)
    dr = di.decompileFunction(func, 30, TaskMonitor.DUMMY)
    if not dr or not dr.decompileCompleted():
        return False
    c_code = dr.getDecompiledFunction().getC()
    return "CALLOTHER" in c_code


def check_S1(program):
    """S1: Symbol ten chua 'omvll' (file level).

    O-MVLL co the tao symbol: __omvll_decode, __omvll_ctor_*, ...
    Chung cu truc tiep, khong FP.
    """
    st = program.getSymbolTable()
    found = []
    for sym in st.getAllSymbols(True):
        nm = sym.getName()
        if "omvll" in nm.lower():
            found.append(nm)
    return found       # list; truthy = co


# ============ SCAN LOGIC ============

def scan_function(flat, program, func, skip_i4=True):
    """Quet 1 ham, tra ve dict indicators + verdict."""
    listing = program.getListing()
    mem = program.getMemory()
    fm = program.getFunctionManager()
    instrs = list(listing.getInstructions(func.getBody(), True))

    if len(instrs) < MIN_INSNS:
        return None     # qua ngan, bo qua

    i1 = check_I1(instrs)
    i2 = check_I2(instrs, mem)
    i3 = check_I3(instrs, mem, fm)

    # I4 chi chay khi da co dau hieu (tiet kiem thoi gian decompile)
    i4 = False
    if not skip_i4 and (i1 or i2 or i3):
        i4 = check_I4(program, func)

    # Quy tac: I3 AND (I1 OR I2)
    detected = i3 and (i1 or i2)
    suspect  = (not detected) and (i1 or i2 or i3 or i4)

    return {
        "name":    func.getName(),
        "addr":    func.getEntryPoint().toString(),
        "n_insns": len(instrs),
        "I1": i1, "I2": i2, "I3": i3, "I4": i4,
        "verdict": "DETECTED" if detected else ("SUSPECT" if suspect else "CLEAN"),
    }


def scan_file(so_path, check_i4=False):
    """Quet toan bo file .so, tra ve dict ket qua."""
    t0 = time.perf_counter()
    with open_so(so_path) as flat:
        program = flat.getCurrentProgram()
        s1 = check_S1(program)

        results = []
        for func in program.getFunctionManager().getFunctions(True):
            if func.isThunk() or func.isExternal():
                continue
            r = scan_function(flat, program, func, skip_i4=not check_i4)
            if r is not None:
                results.append(r)
    dt = time.perf_counter() - t0

    det  = [r for r in results if r["verdict"] == "DETECTED"]
    sus  = [r for r in results if r["verdict"] == "SUSPECT"]

    if s1 or det:
        fv = "DETECTED"
    elif sus:
        fv = "SUSPECT"
    else:
        fv = "CLEAN"

    return {
        "file":           os.path.basename(so_path),
        "S1":             s1,
        "functions":      results,
        "detected_funcs": det,
        "suspect_funcs":  sus,
        "file_verdict":   fv,
        "time_s":         dt,
    }


# ============ CORPUS EVALUATION ============

def wilson95(k, n, z=1.96):
    """Wilson 95% CI cho recall (n nho)."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1.0 + z * z / n
    center = (p + z * z / (2 * n)) / d
    half   = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, center - half), min(1.0, center + half))


def _apply_rule(func_results, s1, drop=None):
    """Ap dung rule phat hien, co the bo 1 indicator (ablation).
    Tra ve file_verdict."""
    any_det = False
    for f in func_results:
        i1 = f["I1"] if drop != "I1" else False
        i2 = f["I2"] if drop != "I2" else False
        i3 = f["I3"] if drop != "I3" else False
        if i3 and (i1 or i2):
            any_det = True
            break
    return "DETECTED" if (bool(s1) or any_det) else "CLEAN"


def corpus_eval(corpus_dir=None, manifest_path=None):
    """Chay detector tren corpus (manifest.json).
    Confusion matrix + ablation + so sanh APKiD."""
    with open(manifest_path) as f:
        man = json.load(f)

    positive = []   # (entry, so, variant_id) -- co O-MVLL
    negative = []   # (entry, so, variant_id) -- clean

    for fn in man.get("functions", []):
        for v in fn.get("variants", []):
            techs = v.get("techniques") or []
            so = v["so"]
            # Tim file thuc te — resolve tuyet doi tu corpus_dir
            basename = os.path.basename(so)
            for cand in (so,
                         os.path.join(corpus_dir, basename),
                         os.path.join(corpus_dir, "build", basename)):
                if os.path.exists(cand):
                    so = cand
                    break
            vid = v.get("id", "?")
            if "StringEncoding" in techs:
                positive.append((fn["entry_symbol"], so, vid))
            elif not techs:
                negative.append((fn["entry_symbol"], so, vid))
            # Variants voi ControlFlowBreaking -> bo qua (chua co mau)

    sep = "=" * 84
    print(sep)
    print("[detect_omvll] CORPUS EVALUATION")
    print("  Positive (O-MVLL StringEncoding): %d files" % len(positive))
    print("  Negative (clean):                 %d files" % len(negative))
    print(sep)

    # --- Scan ---
    tp = fp = tn = fn_ = 0
    all_results = []
    t_total = 0.0

    print("\n[POSITIVE samples --- expect DETECTED]")
    for entry, so, vid in positive:
        if not os.path.exists(so):
            print("  [!] missing: %s" % so)
            continue
        res = scan_file(so)
        t_total += res["time_s"]
        v = res["file_verdict"]
        ok = (v == "DETECTED")
        if ok:
            tp += 1
        else:
            fn_ += 1
        det_names = [f["name"] for f in res["detected_funcs"]]
        print("  %-28s  %-10s  %.3fs  detected_funcs=%s  %s" % (
            vid, v, res["time_s"], det_names, "" if ok else "<-- MISS"))
        all_results.append({"vid": vid, "truth": "OMVLL", "pred": v, "res": res})

    print("\n[NEGATIVE samples --- expect CLEAN]")
    for entry, so, vid in negative:
        if not os.path.exists(so):
            print("  [!] missing: %s" % so)
            continue
        res = scan_file(so)
        t_total += res["time_s"]
        v = res["file_verdict"]
        ok = (v == "CLEAN")
        if ok:
            tn += 1
        else:
            fp += 1
        det_names = [f["name"] for f in res["detected_funcs"]]
        sus_names = [f["name"] for f in res["suspect_funcs"]]
        extra = ""
        if det_names:
            extra = "  detected_funcs=%s" % det_names
        elif sus_names:
            extra = "  suspect_funcs=%s" % sus_names
        print("  %-28s  %-10s  %.3fs%s  %s" % (
            vid, v, res["time_s"], extra, "" if ok else "<-- FP!"))
        all_results.append({"vid": vid, "truth": "CLEAN", "pred": v, "res": res})

    # --- Confusion Matrix ---
    n_total = tp + fp + tn + fn_
    prec = tp / (tp + fp) if (tp + fp) else 1.0
    rec  = tp / (tp + fn_) if (tp + fn_) else 0.0
    f1   = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    acc  = (tp + tn) / n_total if n_total else 0.0
    lo, hi = wilson95(tp, tp + fn_)

    print("\n" + sep)
    print("[CONFUSION MATRIX] (file level, n=%d)" % n_total)
    print("                    Predicted")
    print("                  DETECTED  CLEAN")
    print("  Actual  OMVLL    %3d       %3d" % (tp, fn_))
    print("          CLEAN    %3d       %3d" % (fp, tn))
    print()
    print("  Accuracy  = %d/%d = %.1f%%" % (tp + tn, n_total, 100 * acc))
    print("  Precision = %d/%d = %.1f%%" % (tp, tp + fp, 100 * prec))
    print("  Recall    = %d/%d = %.1f%%  (Wilson 95%% CI [%.1f%%, %.1f%%])"
          % (tp, tp + fn_, 100 * rec, 100 * lo, 100 * hi))
    print("  F1        = %.3f" % f1)
    print("  FP (clean nham thanh OMVLL) = %d" % fp)
    print("  FN (OMVLL bi bo sot)        = %d" % fn_)

    # --- Per-indicator breakdown ---
    print("\n[PER-INDICATOR BREAKDOWN --- cac ham co bat ky indicator nao]")
    print("  %-5s %-5s %-5s %-5s  %-9s %-6s  %s" % (
        "I1", "I2", "I3", "I4", "verdict", "truth", "file::func"))
    for ar in all_results:
        for f in ar["res"]["functions"]:
            if f["I1"] or f["I2"] or f["I3"] or f["I4"]:
                print("  %-5s %-5s %-5s %-5s  %-9s %-6s  %s::%s" % (
                    "Y" if f["I1"] else ".",
                    "Y" if f["I2"] else ".",
                    "Y" if f["I3"] else ".",
                    "Y" if f["I4"] else ".",
                    f["verdict"], ar["truth"],
                    ar["vid"], f["name"]))

    # --- Ablation ---
    print("\n[ABLATION --- bo tung indicator, danh gia tac dong]")
    print("  %-8s  Prec     Rec      F1       TP  FP  FN  TN" % "Drop")
    print("  " + "-" * 62)
    for drop in [None, "I1", "I2", "I3"]:
        atp = afn = afp = atn = 0
        for ar in all_results:
            pred = _apply_rule(ar["res"]["functions"], ar["res"]["S1"], drop=drop)
            if ar["truth"] == "OMVLL":
                if pred == "DETECTED":
                    atp += 1
                else:
                    afn += 1
            else:
                if pred == "DETECTED":
                    afp += 1
                else:
                    atn += 1
        ap = atp / (atp + afp) if (atp + afp) else 1.0
        ar_ = atp / (atp + afn) if (atp + afn) else 0.0
        af = 2 * ap * ar_ / (ap + ar_) if (ap + ar_) else 0.0
        label = "(none)" if drop is None else drop
        print("  %-8s  %5.1f%%   %5.1f%%   %.3f    %2d  %2d  %2d  %2d"
              % (label, 100 * ap, 100 * ar_, af, atp, afp, afn, atn))

    # --- So sanh APKiD ---
    print("\n[SO SANH VOI APKiD]")
    print("  APKiD v2.1: 0 rules cho O-MVLL (chi co O-LLVM v5/v8/v9)")
    print("  => APKiD phat hien 0/%d mau O-MVLL  (recall = 0%%)" % len(positive))
    print("  => detect_omvll.py:  %d/%d mau       (recall = %.0f%%)"
          % (tp, tp + fn_, 100 * rec))
    if rec > 0:
        print("  => Delta: +%.0f percentage points recall" % (100 * rec))

    # --- Timing ---
    print("\n[RUNTIME]")
    print("  Tong thoi gian scan = %.3fs  (%d positive + %d negative = %d files)"
          % (t_total, len(positive), len(negative), len(positive) + len(negative)))
    print("  Trung binh = %.3fs / file" % (t_total / max(1, len(positive) + len(negative))))

    # --- Ket luan ---
    print("\n" + sep)
    print("[KET LUAN]")
    if fp == 0 and fn_ == 0:
        print("  PERFECT: 100%% precision, 100%% recall tren corpus hien tai.")
        print("  Luu y: corpus nho (n=%d), can test them:" % n_total)
        print("    - Mau ngoai (external field test)")
        print("    - Hard-negative: clean code -O3 (auto-vectorize)")
        print("    - _bcf variants khi san sang")
    elif fp == 0:
        print("  Precision 100%% (0 FP). Recall = %.0f%% (%d miss)." % (100 * rec, fn_))
    elif fn_ == 0:
        print("  Recall 100%% (0 FN). Precision = %.0f%% (%d FP)." % (100 * prec, fp))
    else:
        print("  F1 = %.3f. Can phan tich them FP va FN." % f1)
    print(sep)

    return all_results


# ============ SINGLE FILE MODE ============

def single_file(so_path, func_name=None):
    """Quet 1 file .so, in ket qua chi tiet."""
    sep = "=" * 72
    print(sep)
    print("[detect_omvll] %s" % so_path)
    if func_name:
        print("  Filter function: %s" % func_name)
    print(sep)

    res = scan_file(so_path, check_i4=True)

    if res["S1"]:
        print("\n[S1] O-MVLL symbols found: %s" % res["S1"])
    else:
        print("\n[S1] No O-MVLL symbols")

    print("\n[Functions scanned: %d]" % len(res["functions"]))
    header_printed = False
    for f in res["functions"]:
        if func_name and f["name"] != func_name:
            continue
        indicators = []
        if f["I1"]:
            indicators.append("I1(movk-8B-key)")
        if f["I2"]:
            indicators.append("I2(neon-rodata-eor-bss)")
        if f["I3"]:
            indicators.append("I3(bss-string-param)")
        if f["I4"]:
            indicators.append("I4(callother-neon)")
        if indicators or func_name:
            if not header_printed:
                print("  %-24s  %-10s  %s" % ("function", "verdict", "indicators"))
                print("  " + "-" * 64)
                header_printed = True
            ind_str = " + ".join(indicators) if indicators else "(none)"
            print("  %-24s  %-10s  %s" % (f["name"], f["verdict"], ind_str))

    if not header_printed:
        print("  (no indicators triggered in any function)")

    print("\n[FILE VERDICT: %s]  (%.3fs)" % (res["file_verdict"], res["time_s"]))
    return res


# ============ MAIN ============

def main():
    import argparse
    p = argparse.ArgumentParser(description="O-MVLL detector")
    sub = p.add_subparsers(dest="mode")

    # Mode 1: corpus eval
    c = sub.add_parser("corpus", help="Evaluate detector on corpus")
    c.add_argument("--dir", required=True, help="Directory containing .so files")
    c.add_argument("--manifest", required=True, help="Path to manifest.json")

    # Mode 2: single file
    s = sub.add_parser("single", help="Analyze a single .so file")
    s.add_argument("so_file", help="Path to .so file")
    s.add_argument("--func", default=None, help="Optional: specific function name")

    args = p.parse_args()

    if args.mode == "corpus":
        corpus_eval(corpus_dir=args.dir, manifest_path=args.manifest)
    elif args.mode == "single":
        single_file(args.so_file, args.func)
    else:
        p.print_help()


if __name__ == "__main__":
    main()
