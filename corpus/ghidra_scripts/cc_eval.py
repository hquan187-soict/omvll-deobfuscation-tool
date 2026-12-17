#!/usr/bin/env python3
"""
cc_eval.py --- Tuan 9 (W9.1) --- O-MVLL ControlFlowBreaking: Cyclomatic Complexity eval
Ghidra PyGhidra script (CPython 3). Dat tai corpus/ghidra_scripts/.

Chay tu ./corpus/ (macOS, qua venv pyghidra):
    Single:  python ghidra_scripts/cc_eval.py single <bcf.so> <func>  [--clean <clean.so>]
    Eval:    python ghidra_scripts/cc_eval.py eval \
                 --dir . --manifest manifest.json --gt bcf_ground_truth.json

=== MUC TIEU (research Bang 8.1, hang M2 CFBreaking) ===

Chung minh dinh luong rang ControlFlowBreaking lam MEO do thi luong dieu khien
(Control Flow Graph) ma Ghidra dung ra, va deob khoi phuc duoc. Chi so: Cyclomatic
Complexity (do phuc tap chu trinh) McCabe:

        CC = E - N + 2*P

  E = so canh (edge), N = so node (basic block), P = so thanh phan lien thong
  (connected component). Voi 1 ham don luong (single entry) ta lay P=1:
        CC = E - N + 2

Voi MOI ham bi obfuscate, tool do CC o BA trang thai, moi trang thai neo vao MOT
dia chi cu the (KHONG phong doan):

  (a) CC_clean       : ban *_clean.so, function tai entry goc (vd 0x598).
                       -> baseline "dung" (do phuc tap that cua logic).
  (b) CC_ghidra_raw  : ban *_bcf.so, function Ghidra TU DONG tao tai WRAPPER
                       (symbol global <func>, vd 0x610). Day la cai analyst THAY khi
                       mo file obf ma chua biet gi. Wrapper ket thuc bang BR x? voi
                       target KHONG const-prop duoc -> Ghidra khong noi tiep canh
                       -> CFG cut/meo. CC thuong = 1 (1 block, 0 canh ra ngoai) hoac
                       bat thuong, vi decompiler "bo cuoc".
  (c) CC_after_deob  : ban *_bcf.so, SAU KHI script tro Ghidra vao real_entry
                       (clone_addr + prologue_size, vd 0x5d8): disassemble + tao
                       function tai do, roi do CFG cua function moi. Ky vong
                       CC_after_deob == CC_clean (clone body byte-identical voi clean,
                       tru validate_license co 9 diff do BL/ADR fixup -> CC van bang).

Metric dinh nghia truoc (R1 QUY-TAC-BAO-CAO):
  - CC_clean, CC_ghidra_raw, CC_after_deob cho tung ham.
  - Chi tieu: CC_after_deob == CC_clean (khoi phuc dung do phuc tap).
  - FP tren clean = 0: chay tren ban *_clean.so, tool KHONG duoc "deob" gi
    (khong co wrapper -> khong tao real_entry gia). Bao cao cot clean rieng.

=== KHONG PHONG DOAN ===
  - (b) va (c) deu neo vao dia chi tu find_wrappers()/resolve_target() cua
    deob_cfbreak.py (tai dung), KHONG hardcode offset.
  - Neu khong tim thay wrapper tren 1 file BCF -> ghi UNRESOLVED, khong bia CC.
  - CFG lay tu BasicBlockModel cua Ghidra (khong tu dem tay tren disasm text).

Tai dung: open_so, find_wrappers, resolve_target tu deob_cfbreak.py (cung thu muc).

Version: 1.0
"""

import sys, os, json, time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

# Tai dung nguyen xi khung mo file + dinh vi wrapper cua Tuan 8.
import deob_cfbreak as CF

IMAGE_BASE = 0x00100000   # khung headless dung base nay (nhu deob_cfbreak/eval)


# ============ CFG / Cyclomatic Complexity tren BasicBlockModel ============

def _addrset_of_function(program, func):
    """Tra ve AddressSetView = than ham (tap dia chi ham chiem)."""
    return func.getBody()


def count_cfg(program, func):
    """Dem N (node) va E (edge) cua CFG mot ham bang BasicBlockModel cua Ghidra.

    - N = so basic block NAM TRONG than ham.
    - E = so canh (CodeBlockReference) di TU mot block trong ham TOI mot block
      cung nam trong than ham (canh noi bo). Canh ra ngoai (goi ham khac, tail
      call, hoac target khong xac dinh) KHONG tinh vao E cua CFG noi bo -> dung
      voi dinh nghia CC cho 1 ham don le.

    Tra ve dict {N, E, cc, blocks:[...], note}. cc = E - N + 2 (P=1).
    """
    from ghidra.program.model.block import BasicBlockModel
    from ghidra.util.task import TaskMonitor

    body = func.getBody()
    bbm = BasicBlockModel(program)
    monitor = TaskMonitor.DUMMY

    # 1) Thu moi basic block giao voi than ham.
    blocks = []
    it = bbm.getCodeBlocksContaining(body, monitor)
    while it.hasNext():
        blocks.append(it.next())

    # Tap dia chi start cua cac block trong ham -> de xac dinh canh noi bo.
    block_starts = set()
    for b in blocks:
        block_starts.add(b.getFirstStartAddress().getOffset())

    N = len(blocks)
    E = 0
    edge_list = []
    for b in blocks:
        dests = b.getDestinations(monitor)
        while dests.hasNext():
            ref = dests.next()
            dblk = ref.getDestinationBlock()
            dstart = dblk.getFirstStartAddress().getOffset()
            # Chi dem canh toi block NAM TRONG than ham (canh noi bo).
            if dstart in block_starts:
                E += 1
                edge_list.append((b.getFirstStartAddress().getOffset(),
                                  dstart,
                                  str(ref.getFlowType())))

    cc = E - N + 2 if N > 0 else 0
    return {
        "N": N,
        "E": E,
        "cc": cc,
        "blocks": sorted(b.getFirstStartAddress().getOffset() for b in blocks),
        "edges": edge_list,
    }


# ============ Tao function tai 1 dia chi (cho trang thai c) ============

def make_function_at(program, flat, addr, name_hint=None):
    """Tro Ghidra vao real_entry: disassemble (neu can) + tao function tai addr.

    Tra ve (func, created_bool). func=None neu that bai. created_bool=True chi khi
    function CHUA ton tai truoc do va ta vua tao ra -> dung de phan biet "Ghidra
    da tu giai" vs "script phai tao".
    Chay trong transaction rieng (goi ham nay sau khi da mo tx).
    """
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.util.task import TaskMonitor

    fm = program.getFunctionManager()
    existing = fm.getFunctionAt(addr)
    if existing is not None:
        return existing, False

    # Disassemble tai addr (an toan: neu da co code, lenh nay khong pha).
    try:
        dc = DisassembleCommand(addr, None, True)
        dc.applyTo(program, TaskMonitor.DUMMY)
    except Exception as e:
        sys.stderr.write("[make_function_at] disasm warn @0x%x: %s\n"
                         % (addr.getOffset(), e))

    # Tao function.
    try:
        cfc = CreateFunctionCmd(addr)
        cfc.applyTo(program, TaskMonitor.DUMMY)
    except Exception as e:
        sys.stderr.write("[make_function_at] createfunc warn @0x%x: %s\n"
                         % (addr.getOffset(), e))

    func = fm.getFunctionAt(addr)
    return func, (func is not None)


def diagnose_initial(program, wrapper):
    """Chan doan trang thai Ghidra TRUOC khi deob (khong doan):
    Ghidra da tu tao function tai clone_addr / real_entry chua? Neu roi thi
    'deob' cua ta la no-op va phai bao cao trung thuc.

    Tra ve dict {clone_has_func, real_entry_has_func, real_entry_in_some_func}.
    """
    fm = program.getFunctionManager()
    clone_addr = wrapper.get("clone_addr")
    real_entry = wrapper.get("real_entry")
    d = {}
    if clone_addr is not None:
        d["clone_has_func"] = fm.getFunctionAt(clone_addr) is not None
    if real_entry is not None:
        d["real_entry_has_func"] = fm.getFunctionAt(real_entry) is not None
        # real_entry co nam trong than mot function nao do khong (ke ca clone)?
        containing = fm.getFunctionContaining(real_entry)
        d["real_entry_in_func"] = (containing.getName()
                                   if containing is not None else None)
    return d


# ============ Do 3 trang thai cho 1 ham BCF ============

def eval_one_function(bcf_flat, bcf_program, clean_flat, clean_program,
                      func_name, wrapper):
    """Do CC_ghidra_raw (b) + CC_after_deob (c) tren bcf_program; CC_clean (a)
    tren clean_program (neu co). wrapper = dict tu find_wrappers/resolve_target.

    Tra ve dict ket qua day du cho 1 ham.
    """
    out = {"function": func_name}

    # ---- (a) CC_clean ----
    if clean_program is not None:
        from ghidra.program.flatapi import FlatProgramAPI  # noqa
        cfm = clean_program.getFunctionManager()
        cfunc = None
        for f in cfm.getFunctions(True):
            if f.getName() == func_name and not f.isExternal() and not f.isThunk():
                cfunc = f
                break
        if cfunc is not None:
            cc = count_cfg(clean_program, cfunc)
            out["clean"] = {"entry": "0x%x" % cfunc.getEntryPoint().getOffset(),
                            "N": cc["N"], "E": cc["E"], "cc": cc["cc"]}
        else:
            out["clean"] = {"error": "khong tim thay ham clean '%s'" % func_name}
    else:
        out["clean"] = {"error": "khong co ban clean"}

    # ---- (b) CC_ghidra_raw : function tai WRAPPER (cai Ghidra tu tao) ----
    wrapper_func = wrapper.get("wrapper_func")
    if wrapper_func is not None:
        cc_raw = count_cfg(bcf_program, wrapper_func)
        out["ghidra_raw"] = {
            "entry": "0x%x" % wrapper["wrapper_addr"].getOffset(),
            "N": cc_raw["N"], "E": cc_raw["E"], "cc": cc_raw["cc"],
            "note": "function Ghidra tu tao tai wrapper (BR target unknown -> CFG cut)",
        }
    else:
        out["ghidra_raw"] = {"error": "khong co wrapper_func"}

    # ---- (c) CC_after_deob : tao function tai real_entry roi do ----
    real_entry = wrapper.get("real_entry")
    if real_entry is None:
        out["after_deob"] = {"error": "wrapper unresolved: %s"
                             % wrapper.get("unresolved")}
        return out

    # Chan doan trang thai ban dau (truoc deob) -- trung thuc, khong doan.
    out["diagnose_before"] = diagnose_initial(bcf_program, wrapper)

    tx = bcf_program.startTransaction("cc_eval make real_entry")
    created = False
    try:
        rfunc, created = make_function_at(bcf_program, bcf_flat, real_entry,
                                          name_hint="deob_" + func_name)
    finally:
        bcf_program.endTransaction(tx, True)

    if rfunc is None:
        out["after_deob"] = {"error": "khong tao duoc function tai real_entry 0x%x"
                             % real_entry.getOffset()}
        return out

    cc_deob = count_cfg(bcf_program, rfunc)
    out["after_deob"] = {
        "entry": "0x%x" % real_entry.getOffset(),
        "N": cc_deob["N"], "E": cc_deob["E"], "cc": cc_deob["cc"],
        "created_function": created,
        "note": "function tao tai real_entry (clone_addr + prologue_size)",
    }
    return out


# ============ EVAL toan corpus ============

def _variant_paths(corpus_dir, man):
    """Tra ve (bcf_list, clean_map): bcf_list = [(entry, so, vid)],
    clean_map = {entry_symbol: clean_so_path}."""
    def resolve(so):
        base = os.path.basename(so)
        for cand in (so, os.path.join(corpus_dir, base),
                     os.path.join(corpus_dir, "build", base)):
            if os.path.exists(cand):
                return cand
        return so

    bcf_list, clean_map = [], {}
    for fn in man.get("functions", []):
        entry = fn["entry_symbol"]
        for v in fn.get("variants", []):
            techs = v.get("techniques") or []
            so = resolve(v["so"])
            if techs == ["ControlFlowBreaking"]:
                bcf_list.append((entry, so, v.get("id")))
            elif not techs:
                clean_map[entry] = so
    return bcf_list, clean_map


def eval_corpus(corpus_dir, manifest_path, gt_path=None):
    with open(manifest_path) as f:
        man = json.load(f)

    bcf_list, clean_map = _variant_paths(corpus_dir, man)

    gt_map = {}
    if gt_path and os.path.exists(gt_path):
        with open(gt_path) as f:
            gt_doc = json.load(f)
        gt_map = {g["function"]: g for g in gt_doc.get("ground_truth", [])
                  if "error" not in g}

    sep = "=" * 92
    print(sep)
    print("[cc_eval] CYCLOMATIC COMPLEXITY --- Tuan 9 W9.1")
    print("  CC = E - N + 2  (McCabe, P=1).  BasicBlockModel cua Ghidra.")
    print("  BCF files: %d" % len(bcf_list))
    print(sep)

    results = []
    t0 = time.perf_counter()

    for entry, bcf_so, vid in bcf_list:
        if not os.path.exists(bcf_so):
            print("  [!] missing BCF: %s" % bcf_so)
            continue
        clean_so = clean_map.get(entry)

        print("\n[%s]  entry=%s" % (vid, entry))

        # Mo ban clean (neu co) -> giu program de do (a).
        clean_ctx = None
        if clean_so and os.path.exists(clean_so):
            clean_ctx = CF.open_so(clean_so)
            clean_flat = clean_ctx.__enter__()
            clean_program = clean_flat.getCurrentProgram()
        else:
            clean_flat = clean_program = None
            print("  [!] khong co ban clean cho %s" % entry)

        try:
            with CF.open_so(bcf_so) as bcf_flat:
                bcf_program = bcf_flat.getCurrentProgram()
                res = CF.analyze(bcf_flat, bcf_program)
                wrappers = res["wrappers"]
                # Chi do ham co ten trung entry_symbol (wrapper giu ten goc).
                target = None
                for w in wrappers:
                    if w["func_name"] == entry:
                        target = w
                        break
                if target is None:
                    print("  [!] khong thay wrapper ten %s (thay: %s)"
                          % (entry, [w["func_name"] for w in wrappers]))
                    results.append({"function": entry, "variant": vid,
                                    "error": "no wrapper"})
                    continue

                r = eval_one_function(bcf_flat, bcf_program,
                                      clean_flat, clean_program,
                                      entry, target)
                r["variant"] = vid
                results.append(r)

                a = r.get("clean", {})
                b = r.get("ghidra_raw", {})
                c = r.get("after_deob", {})
                print("  (a) CC_clean      : N=%s E=%s CC=%s"
                      % (a.get("N", "?"), a.get("E", "?"), a.get("cc", a.get("error"))))
                print("  (b) CC_ghidra_raw : N=%s E=%s CC=%s   [%s]"
                      % (b.get("N", "?"), b.get("E", "?"), b.get("cc", b.get("error")),
                         b.get("note", "")))
                print("  (c) CC_after_deob : N=%s E=%s CC=%s   [%s]"
                      % (c.get("N", "?"), c.get("E", "?"), c.get("cc", c.get("error")),
                         c.get("note", "")))
                if "cc" in a and "cc" in c:
                    verdict = "KHOI PHUC DUNG" if a["cc"] == c["cc"] else "LECH <--"
                    print("  => CC_after_deob %s CC_clean : %s"
                          % ("==" if a["cc"] == c["cc"] else "!=", verdict))
        finally:
            if clean_ctx is not None:
                clean_ctx.__exit__(None, None, None)

    # ---- FP check: chay tren ban clean, tool khong duoc tao wrapper/real_entry ----
    print("\n" + sep)
    print("[FP CHECK] tren ban *_clean.so --- ky vong 0 wrapper (khong deob gi)")
    fp = 0
    for entry, clean_so in clean_map.items():
        if not os.path.exists(clean_so):
            continue
        with CF.open_so(clean_so) as flat:
            program = flat.getCurrentProgram()
            res = CF.analyze(flat, program)
            n = res["n_wrappers"]
            fp += n
            print("  %-26s wrappers=%d %s" % (entry, n, "" if n == 0 else "<-- FP!"))

    dt = time.perf_counter() - t0

    # ---- Bang tong hop ----
    print("\n" + sep)
    print("[BANG TONG HOP CC]  (metric dinh nghia truoc)")
    print("  %-22s %8s %8s %8s   %s"
          % ("function", "clean", "raw", "deob", "khoi phuc?"))
    print("  " + "-" * 70)
    all_ok = True
    for r in results:
        if "error" in r:
            print("  %-22s  ERROR: %s" % (r.get("function"), r["error"]))
            all_ok = False
            continue
        a = r.get("clean", {}); b = r.get("ghidra_raw", {}); c = r.get("after_deob", {})
        ca = a.get("cc", "?"); cb = b.get("cc", "?"); cc_ = c.get("cc", "?")
        ok = (isinstance(ca, int) and isinstance(cc_, int) and ca == cc_)
        all_ok = all_ok and ok
        print("  %-22s %8s %8s %8s   %s"
              % (r["function"], ca, cb, cc_, "OK" if ok else "LECH"))

    print("\n  FP tren clean = %d (ky vong 0)" % fp)
    print("  Runtime = %.3fs" % dt)
    print("\n" + sep)
    if all_ok and fp == 0:
        print("[KET LUAN] CC_after_deob == CC_clean cho moi ham; FP=0. "
              "Module 2 khoi phuc dung do phuc tap CFG.")
    else:
        print("[KET LUAN] Can review: co ham lech CC hoac FP>0.")
    print(sep)

    return results


# ============ SINGLE ============

def single_file(bcf_so, func_name, clean_so=None):
    sep = "=" * 72
    print(sep)
    print("[cc_eval single] %s  func=%s" % (bcf_so, func_name))
    print(sep)

    clean_ctx = None
    clean_flat = clean_program = None
    if clean_so and os.path.exists(clean_so):
        clean_ctx = CF.open_so(clean_so)
        clean_flat = clean_ctx.__enter__()
        clean_program = clean_flat.getCurrentProgram()

    try:
        with CF.open_so(bcf_so) as bcf_flat:
            bcf_program = bcf_flat.getCurrentProgram()
            res = CF.analyze(bcf_flat, bcf_program)
            target = None
            for w in res["wrappers"]:
                if w["func_name"] == func_name:
                    target = w
                    break
            if target is None:
                print("  [!] khong thay wrapper %s (thay: %s)"
                      % (func_name, [w["func_name"] for w in res["wrappers"]]))
                return
            r = eval_one_function(bcf_flat, bcf_program, clean_flat, clean_program,
                                  func_name, target)
            print(json.dumps(r, indent=2, ensure_ascii=False))
    finally:
        if clean_ctx is not None:
            clean_ctx.__exit__(None, None, None)


# ============ MAIN ============

def main():
    import argparse
    p = argparse.ArgumentParser(description="O-MVLL BCF Cyclomatic Complexity eval")
    sub = p.add_subparsers(dest="mode")

    s = sub.add_parser("single", help="Do CC 1 ham")
    s.add_argument("bcf_so")
    s.add_argument("func")
    s.add_argument("--clean", default=None)

    e = sub.add_parser("eval", help="Do CC toan corpus")
    e.add_argument("--dir", required=True)
    e.add_argument("--manifest", required=True)
    e.add_argument("--gt", default="bcf_ground_truth.json")

    args = p.parse_args()
    if args.mode == "single":
        single_file(args.bcf_so, args.func, args.clean)
    elif args.mode == "eval":
        eval_corpus(args.dir, args.manifest, args.gt)
    else:
        p.print_help()


if __name__ == "__main__":
    main()
