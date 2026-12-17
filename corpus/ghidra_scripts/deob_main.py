#!/usr/bin/env python3
# deob_main.py --- Tuan 12 + C + D --- pipeline go roi day du cho MOI to hop ky thuat O-MVLL.
#   [1] detect3 (3 ky thuat; BCF truoc de tao function real code)
#   [2] ControlFlowBreaking: wrapper -> real code (annotate)
#   [3b] ControlFlowFlattening: khoi phuc may trang thai tren real code (annotate)
#   [4] StringEncoding: static (deob_strings) + B4 (emu NEON kiem chung chuoi static)
#   [4b] co CFF: emu VAO THANG tung case (trang thai luc vao case tu deob_cff) -> chuoi + buffer + callsite
#   [4c] khong CFF: sweep emu tu entry toi dau moi basic block (Tuan 10) -> chuoi scalar static bo sot
# Thu tu nguoc voi O-MVLL (StringEncoding -> CFF -> BCF): go BCF -> CFF -> chuoi.
# Moi buoc emu chi them/sua khi CHUNG MINH duoc (duy nhat 1 dia chi/1 callsite khop); con lai giu static.
# ANNOTATE, KHONG PATCH.
# Chay:  python ghidra_scripts/deob_main.py <file.so> [entry] [--no-emu]
#        python ghidra_scripts/deob_main.py --eval            (33 .so: moi to hop + clean + hard negative)
import sys, os, time, json, hashlib, collections
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import deob_strings as D
import deob_cfbreak as CB
import detect_omvll as DT
import detect3 as DT3
from detect3 import SHORT
import cc_eval as CC
import w10_emu_neon as E
import deob_cff as CF
from w6_eval import CLASS, norm, is_prefix, wilson

def b4_verify(program, func, res):
    """Goi emulator cho tung rec; chi ap dung 2 luat o dau file. Tra Counter verdict."""
    af = program.getAddressFactory().getDefaultAddressSpace(); cnt = collections.Counter()
    for rec in res["recovered"]:
        st = {"ushl_calls": 0}
        e = E.emulate_rec(program, func, rec, E.make_neon_library(st))
        ep = e.get("plain", b"").decode("latin-1")
        v = E.classify(rec["plain"], ep, rec["buf"], e.get("bss_written", []))
        rec["b4"] = v; cnt[v.split("@")[0]] += 1
        if v.startswith("TEXT-AGREE/B4-BUF@"):
            rec["buf"] = af.getAddress(int(v.split("@")[1], 16)); rec["buf_via"] = "B4-emu"
        elif v == "EMU-EXTENDS":
            rec["plain_static"], rec["plain"], rec["text_via"] = rec["plain"], ep, "B4-emu"
        # callsite do emu CHUNG MINH: tai lenh call dau tien sau stub, 1 trong x0..x3 == dia chi buffer.
        # Khac callsite static (PARAM-slot "call ke tiep theo dia chi") -> sua, dem lai de bao cao.
        sc, sa = e.get("stop_call"), e.get("stop_args") or []
        if rec["buf"] is not None and sc is not None and rec["buf"].getOffset() in sa:
            ins = program.getListing().getInstructionAt(sc)
            if rec.get("callsite") is None: cnt["callsite_added"] += 1
            elif rec["callsite"] != sc: cnt["callsite_corrected"] += 1; rec["callsite_static"] = rec["callsite"]
            else: cnt["callsite_confirmed"] += 1
            rec["callsite"], rec["callee"], rec["call_via"] = sc, D.callee_of(ins, program.getFunctionManager()), "B4-emu"
        elif rec.get("callsite") is not None:
            cnt["callsite_unverified"] += 1
    return cnt

def cff_emu_strings(program, func, r):
    """Tuan D --- chuoi duoi CFF: emu tu entry + VAO THANG moi case (trang thai luc vao case = MEET cac path toi,
    tu deob_cff). Tra tap (dia chi .bss, chuoi) da duoc ghi. Xem w10_emu_neon.emulate_case."""
    af = program.getAddressFactory().getDefaultAddressSpace()
    e0 = CF.St(); CF.set_reg(program, e0, "sp", CF.SP0, 8); starts = [(func.getEntryPoint(), e0.m)]
    for s, c in r["states"].items():
        st = CF.St(r["arrive_state"].get(s, r["inv"]).m); CF.set_reg(program, st, r["sreg"], s)
        starts.append((af.getAddress(c), st.m))
    pairs, uses = set(), collections.defaultdict(set)
    for a, m in starts:
        e = E.emulate_case(program, func, a, m, E.make_neon_library({"ushl_calls": 0}))
        pairs |= set(e["bss_written"])
        for pc, args in e["calls"]:
            for v in args: uses[v].add(pc)
    return pairs, uses     # uses: gia tri doi so -> tap lenh call nhan no (de chung minh callsite cua buffer)

def sweep_emu_strings(program, func):
    """Ham co StringEncoding nhung KHONG CFF: sweep Tuan 10 (emu tu entry lai toi DAU MOI basic block roi chay
    tu nhien toi call ke tiep). Bat ca chuoi giai bang vong lap scalar ma static khong nham toi."""
    from ghidra.program.model.block import BasicBlockModel
    from ghidra.util.task import TaskMonitor
    it = BasicBlockModel(program).getCodeBlocksContaining(func.getBody(), TaskMonitor.DUMMY); pairs = set()
    while it.hasNext():
        e = E.emulate_to(program, func, it.next().getFirstStartAddress(), None, E.make_neon_library({"ushl_calls": 0}), True, False)
        pairs |= set(e.get("bss_written", []))
    return pairs

def merge_cff_emu(recs, pairs, program, fname, via="CFF-emu", uses=None):
    """Gop ket qua emu-theo-case vao rec static. KHONG doan: chi gan buf khi DUY NHAT 1 dia chi khop."""
    af = program.getAddressFactory().getDefaultAddressSpace(); cnt = collections.Counter(); used = set()
    for rec in recs:
        p = rec["plain"]
        if rec["buf"] is not None:
            at = [t for a, t in pairs if a == str(rec["buf"])]; used.add(str(rec["buf"]))
            if p in at: cnt["confirmed"] += 1
            elif len(p) >= 3 and any(t.startswith(p) for t in at):
                rec["plain_static"], rec["plain"], rec["text_via"] = p, next(t for t in at if t.startswith(p)), via
                cnt["extended"] += 1
            else: cnt["unverified"] += 1
        else:
            cand = {(a, t) for a, t in pairs if t == p or (len(p) >= 3 and t.startswith(p))}
            if len({a for a, _ in cand}) == 1:
                a, t = sorted(cand)[0]; rec["buf"], rec["buf_via"] = af.getAddress(int(a, 16)), via; used.add(a)
                if t != p: rec["plain_static"], rec["plain"], rec["text_via"] = p, t, via
                cnt["buf_added"] += 1
            else: cnt["unverified"] += 1
    for a, t in sorted(pairs):
        if a in used: continue
        recs.append({"plain": t, "buf": af.getAddress(int(a, 16)), "buf_via": via, "text_via": via,
                     "callsite": None, "callee": None, "func": fname, "b4": "-"}); used.add(a); cnt["added"] += 1
    if uses is not None:          # callsite do emu CHUNG MINH: dia chi buffer xuat hien trong x0..x3 cua DUY NHAT 1 lenh call
        fm = program.getFunctionManager()
        for rec in recs:
            if rec.get("callsite") is not None or rec["buf"] is None: continue
            pcs = uses.get(rec["buf"].getOffset(), set())
            if len(pcs) == 1:
                ca = af.getAddress(next(iter(pcs))); ins = program.getListing().getInstructionAt(ca)
                rec["callsite"], rec["callee"], rec["call_via"] = ca, D.callee_of(ins, fm), via; cnt["callsite_added"] += 1
    return cnt

def run(flat, program, entry=None, use_emu=True, annotate=True, log=print):
    t0 = time.perf_counter(); out = {}
    # [1] detect 3 ky thuat (detect3: BCF truoc -> tao function real code -> StringEncoding -> CFF)
    rep, objs = DT3.detect_program(flat, program)
    out["detect_report"], out["detect"], out["techs"] = rep, rep["verdict"], rep["techniques_found"]
    log("[1] detect: %s" % rep["verdict"])
    # [2] ControlFlowBreaking: wrapper -> real_entry (function da tao o detect3)
    cf, real_of = objs["cf"], objs["real_of"]
    if annotate and cf["wrappers"]: CB.annotate_cfbreak(flat, program, cf["wrappers"])
    out["wrappers"], out["resolved"] = cf["n_wrappers"], cf["n_resolved"]
    log("[2] cfbreak: wrappers=%d resolved=%d  %s" % (cf["n_wrappers"], cf["n_resolved"],
        ", ".join("%s->%s" % (k, v.getEntryPoint()) for k, v in real_of.items())))
    # [3] ham dich: entry (qua real_of neu la wrapper) hoac moi ham detector bat StringEncoding + real code
    if entry:
        f = real_of.get(entry) or D.find_entry(program, entry); targets = [f] if f else []
    else:
        seen, targets = set(), []
        for f in list(objs["se_funcs"]) + list(real_of.values()):
            if f.getEntryPoint().getOffset() not in seen:
                seen.add(f.getEntryPoint().getOffset()); targets.append(f)
    # [3b] CFF: O-MVLL chay StringEncoding -> CFF -> BCF, nen khoi phuc may trang thai tren REAL code (sau [2]).
    # Chi annotate, khong doi dia chi code -> buoc chuoi phia sau khong bi anh huong.
    tset = {f.getEntryPoint().getOffset() for f in targets}
    out["cff"] = []; cff_of = {}
    for k, (f, r) in objs["cff_of"].items():
        if entry and k not in tset: continue
        cff_of[k] = r; out.setdefault("_cff", {})[k] = (f, r)
        if annotate: CF.annotate(flat, program, f, r)
        out["cff"].append({"func": f.getName(), "cases": len(r["cases"]), "edges": sum(len(v) for v in r["edges"].values()),
                           "fake_default": bool(r["default_blocks"]), "cc": CF.recovered_cc(r)["cc"]})
        log("[3b] CFF %s: dispatcher@0x%x (%d ban sao) state=%s cases=%d fake_default=%s CC_rec=%d" % (f.getName(),
            r["head"], len(r["heads"]), r["sreg"], len(r["cases"]), bool(r["default_blocks"]), CF.recovered_cc(r)["cc"]))
    # [4] strings + [5] B4 + [4b] chuoi duoi CFF
    out["recovered"], out["b4"] = [], collections.Counter()
    for f in targets:
        res = D.analyze_strings(flat, program, f)
        if use_emu: out["b4"] += b4_verify(program, f, res)
        r = cff_of.get(f.getEntryPoint().getOffset())
        if use_emu and r is not None and "StringEncoding" in out["techs"]:
            pairs, uses = cff_emu_strings(program, f, r)
            c = merge_cff_emu(res["recovered"], pairs, program, f.getName(), "CFF-emu", uses)
            out["b4"] += collections.Counter({"cffemu_" + k: v for k, v in c.items()})
            log("[4b] CFF-emu %s: %s" % (f.getName(), dict(c)))
        elif use_emu and "StringEncoding" in out["techs"]:                 # [4c] sweep block (khong CFF)
            c = merge_cff_emu(res["recovered"], sweep_emu_strings(program, f), program, f.getName(), "sweep-emu")
            out["b4"] += collections.Counter({"sweep_" + k: v for k, v in c.items()})
            log("[4c] sweep-emu %s: %s" % (f.getName(), dict(c)))
        if annotate: D.annotate(flat, program, res["recovered"])
        for x in res["recovered"]: x["func"] = f.getName()
        out["recovered"] += res["recovered"]
    out["time_s"] = time.perf_counter() - t0
    log("[4] strings on %s:" % [f.getName() for f in targets])
    for x in out["recovered"]:
        via = "/".join(v for v in (x.get("buf_via"), x.get("text_via"), x.get("call_via") and "call:B4") if v)
        log('    "%s"  buf=%s%s  call=%s(%s)  B4=%s' % (D.esc(x["plain"]), x["buf"], " (%s)" % via if via else "",
            x.get("callee") or "-", x.get("callsite") or "-", x.get("b4", "-")))
    log("[SUMMARY] detect=%s wrappers=%d/%d cff=%d strings=%d buf=%d/%d time=%.2fs"
        % (out["detect"], out["resolved"], out["wrappers"], len(out["cff"]), len(out["recovered"]),
           sum(1 for x in out["recovered"] if x["buf"] is not None), len(out["recovered"]), out["time_s"]))
    return out

def sha256(p):
    with open(p, "rb") as fh: return hashlib.sha256(fh.read()).hexdigest()

# ------------------------------------------------------------------ danh gia toan corpus (Tuan D)
TAG = {"str": "StringEncoding", "bcf": "ControlFlowBreaking", "fla": "ControlFlowFlattening"}

def eval_samples():
    """(entry, so, id, techniques GT, chuoi GT). Bo mau trung sha256 (generic.py tai tao dung byte cac mau cu)."""
    import glob
    man = json.load(open("manifest.json")); gt_of = {f["entry_symbol"]: f["ground_truth"]["strings"] for f in man["functions"]}
    S = [(f["entry_symbol"], v["so"], v["id"], v.get("techniques") or []) for f in man["functions"] for v in f["variants"]]
    S += [(fn, "build/lib%s_fla.so" % fn, "%s_fla" % fn, ["ControlFlowFlattening"])
          for fn in ("vending_fsm", "classify_number", "sum_digits_checksum")]
    for so in sorted(glob.glob("build/combo/*.so")):
        fn, tag = os.path.basename(so)[3:-3].split("__")
        S.append((fn, so, "%s__%s" % (fn, tag), [TAG[t] for t in tag.split("_")]))
    S.append(("vm_run", "build/libhardneg_O2.so", "hardneg_O2", []))   # hard negative: VM + FSM viet tay
    out, seen, dup = [], {}, []
    for e, so, vid, t in S:
        h = sha256(so)
        if h in seen: dup.append((vid, seen[h])); continue
        seen[h] = vid; out.append((e, so, vid, t, gt_of.get(e, [])))
    return out, dup

def evaluate():
    samples, dup = eval_samples()
    print("=" * 100); print("[deob_main --eval] run_utc=%s  n=%d .so (bo %d ban trung sha256: %s)" % (
        time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), len(samples), len(dup), ", ".join("%s=%s" % d for d in dup)))
    print("=" * 100)
    rows, per_str = [], []
    for entry, so, vid, techs, gt in samples:
        print("\n### %s (%s) GT=%s" % (vid, so, "+".join(SHORT[t] for t in techs) or "clean"))
        with D.open_so(so) as flat:
            program = flat.getCurrentProgram()
            abl_cf = abl_cff = None
            if "StringEncoding" in techs and "ControlFlowBreaking" in techs:   # ablation: khong qua cfbreak
                fw = D.find_entry(program, entry)
                abl_cf = len([r for r in D.analyze_strings(flat, program, fw)["recovered"] if norm(r["plain"]) in map(norm, gt)]) if fw else 0
            ent = entry if D.find_entry(program, entry) else None
            out = run(flat, program, ent, True, True, log=lambda s: print("    " + s))
            if "StringEncoding" in techs and "ControlFlowFlattening" in techs:  # ablation: bo buoc [4b]
                abl_cff = sum(1 for r in out["recovered"] if r.get("text_via") != "CFF-emu" and r.get("buf_via") != "CFF-emu"
                              and norm(r.get("plain_static", r["plain"])) in map(norm, gt))
        rn = [norm(r["plain"]) for r in out["recovered"]]
        rn_static = [norm(r.get("plain_static", r["plain"])) for r in out["recovered"] if r.get("text_via") not in ("CFF-emu", "sweep-emu") or r.get("plain_static")]
        str_gt = gt if "StringEncoding" in techs else []
        for g in str_gt:
            gn = norm(g)
            def st_of(lst): return "FULL" if gn in lst else ("PARTIAL" if any(is_prefix(x, gn) for x in lst) else "MISS")
            per_str.append((vid, techs, g, CLASS.get((entry, g), "neon"), st_of(rn_static), st_of(rn)))
        tp = sum(1 for x in rn if any(x == norm(g) or is_prefix(x, norm(g)) for g in str_gt))
        rows.append({"id": vid, "techs": techs, "found": out["techs"], "wrappers": out["wrappers"], "resolved": out["resolved"],
                     "cff": out["cff"], "rec": len(rn), "tp": tp, "fp": len(rn) - tp, "gt": len(str_gt),
                     "full": sum(1 for g in str_gt if norm(g) in rn),
                     "buf": sum(1 for r in out["recovered"] if r["buf"] is not None),
                     "call": sum(1 for r in out["recovered"] if r.get("callsite") is not None),
                     "b4": dict(out["b4"]), "abl_cf": abl_cf, "abl_cff": abl_cff, "t": round(out["time_s"], 2), "sha256": sha256(so)})
    code = lambda ts: "+".join(SHORT[t] for t in DT3.TECHS if t in ts) or "clean"
    print("\n" + "=" * 100); print("[BANG 1] tung file (n = %d)" % len(rows))
    print("  %-30s %-12s %-12s %-3s %-7s %-6s %-9s %-4s %-5s %-6s" % ("file", "GT", "detect", "ok", "wrap", "cff", "chuoi", "FP", "buf", "t(s)"))
    for r in rows:
        print("  %-30s %-12s %-12s %-3s %-7s %-6s %-9s %-4d %-5s %-6.2f" % (r["id"], code(r["techs"]), code(r["found"]),
              "Y" if set(r["techs"]) == set(r["found"]) else "N", "%d/%d" % (r["resolved"], r["wrappers"]),
              ",".join(str(c["cases"]) for c in r["cff"]) or "-", "%d/%d" % (r["full"], r["gt"]) if r["gt"] else "-",
              r["fp"], "%d/%d" % (r["buf"], r["rec"]) if r["rec"] else "-", r["t"]))
    print("\n[BANG 2] detector theo ky thuat (TP/FP/FN/TN tren %d file) + khop dung TAP ky thuat" % len(rows))
    for t in DT3.TECHS:
        tp = sum(1 for r in rows if t in r["techs"] and t in r["found"]); fn = sum(1 for r in rows if t in r["techs"] and t not in r["found"])
        fp = sum(1 for r in rows if t not in r["techs"] and t in r["found"]); tn = len(rows) - tp - fn - fp
        lo, hi = wilson(tp, tp + fn)
        print("  %-22s TP=%-3d FN=%-3d FP=%-3d TN=%-3d recall=%d/%d (Wilson95 [%.1f%%,%.1f%%]) precision=%d/%d" % (
              t, tp, fn, fp, tn, tp, tp + fn, 100 * lo, 100 * hi, tp, tp + fp))
    ex = sum(1 for r in rows if set(r["techs"]) == set(r["found"])); lo, hi = wilson(ex, len(rows))
    print("  khop dung tap ky thuat: %d/%d file (Wilson95 [%.1f%%,%.1f%%])" % (ex, len(rows), 100 * lo, 100 * hi))
    print("\n[BANG 3] deob theo TO HOP ky thuat")
    print("  %-12s %-4s %-16s %-14s %-18s %-8s %-6s" % ("to hop", "n", "BCF resolve", "CFF khoi phuc", "chuoi FULL/GT", "FP", "buf"))
    for combo in ["clean", "str", "bcf", "fla", "str+bcf", "str+fla", "bcf+fla", "str+bcf+fla"]:
        sel = [r for r in rows if code(r["techs"]) == combo]
        if not sel: continue
        b = [r for r in sel if "ControlFlowBreaking" in r["techs"]]; c = [r for r in sel if "ControlFlowFlattening" in r["techs"]]
        g = sum(r["gt"] for r in sel); f = sum(r["full"] for r in sel)
        print("  %-12s %-4d %-16s %-14s %-18s %-8d %-6s" % (combo, len(sel),
              "%d/%d" % (sum(r["resolved"] for r in b), sum(r["wrappers"] for r in b)) if b else "-",
              "%d/%d" % (sum(1 for r in c if r["cff"]), len(c)) if c else "-",
              "%d/%d" % (f, g) if g else "-", sum(r["fp"] for r in sel),
              "%d/%d" % (sum(r["buf"] for r in sel), sum(r["rec"] for r in sel)) if sum(r["rec"] for r in sel) else "-"))
    obf = [r for r in rows if r["techs"]]; cln = [r for r in rows if not r["techs"]]
    print("  wrapper tren file khong BCF = %d ; dispatcher tren file khong CFF = %d ; chuoi tren file khong StringEncoding = %d" % (
          sum(r["wrappers"] for r in rows if "ControlFlowBreaking" not in r["techs"]),
          sum(len(r["cff"]) for r in rows if "ControlFlowFlattening" not in r["techs"]),
          sum(r["rec"] for r in rows if "StringEncoding" not in r["techs"])))
    print("\n[BANG 4] tung chuoi GT: static(+B4) -> pipeline day du")
    for vid, techs, g, cls, s0, s1 in per_str:
        print("  %-30s %-20s %-7s %-8s -> %-8s" % (vid, '"%s"' % D.esc(g), cls, s0, s1))
    print("\n[BANG 5] metric (mau so ghi ro)")
    for name, flt in (("co StringEncoding (moi to hop)", lambda t: True), ("str khong CFF", lambda t: "ControlFlowFlattening" not in t),
                      ("str + CFF", lambda t: "ControlFlowFlattening" in t)):
        for ctag, cf_ in (("NEON", lambda c: c == "neon"), ("tat ca GT", lambda c: True)):
            sel = [p for p in per_str if flt(p[1]) and cf_(p[3])]
            for i, mode in ((4, "static"), (5, "day du")):
                f = sum(1 for p in sel if p[i] == "FULL"); pa = sum(1 for p in sel if p[i] == "PARTIAL"); n = len(sel); lo, hi = wilson(f, n)
                print("  %-32s %-10s %-7s recall_strict=%d/%d=%.1f%% (Wilson95 [%.1f%%,%.1f%%])  lenient=%d/%d" % (
                      name, ctag, mode, f, n, 100.0 * f / n if n else 0, 100 * lo, 100 * hi, f + pa, n))
    tpn = sum(r["tp"] for r in rows); fpn = sum(r["fp"] for r in rows)
    print("  precision chuoi = %d/%d  FP=%d" % (tpn, tpn + fpn, fpn))
    for r in rows:
        if r["abl_cf"] is not None: print("  ablation %-28s khong qua cfbreak: %d/%d chuoi GT ; day du %d/%d" % (r["id"], r["abl_cf"], r["gt"], r["full"], r["gt"]))
        if r["abl_cff"] is not None: print("  ablation %-28s bo buoc [4b] CFF-emu: %d/%d chuoi GT ; day du %d/%d" % (r["id"], r["abl_cff"], r["gt"], r["full"], r["gt"]))
    b4 = collections.Counter()
    for r in rows: b4.update(r["b4"])
    print("  B4/CFF-emu verdict tong: %s" % dict(b4))
    print("  runtime tong (pipeline, khong tinh auto-analysis) = %.2fs" % sum(r["t"] for r in rows))
    print("=" * 100)
    with open("wD_eval_rows.json", "w") as fh: json.dump({"rows": rows, "per_string": per_str, "dup": dup}, fh, indent=1, ensure_ascii=False)

def main():
    a = sys.argv[1:]
    if a and a[0] == "--eval": evaluate(); return
    if not a: print(__doc__ or "usage: deob_main.py <file.so> [entry] [--no-emu] | --eval"); return
    so = a[0]; entry = next((x for x in a[1:] if not x.startswith("--")), None)
    with D.open_so(so) as flat:
        run(flat, flat.getCurrentProgram(), entry, "--no-emu" not in a)

if __name__ == "__main__": main()
