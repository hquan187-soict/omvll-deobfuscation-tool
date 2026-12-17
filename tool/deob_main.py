#!/usr/bin/env python3
# deob_main.py --- pipeline go roi day du cho MOI to hop ky thuat O-MVLL.
#   [1] detect3 (3 ky thuat; BCF truoc de tao function real code)
#   [2] ControlFlowBreaking: wrapper -> real code (annotate)
#   [3b] ControlFlowFlattening: khoi phuc may trang thai tren real code (annotate)
#   [4] StringEncoding: static (deob_strings) + B4 (emu NEON kiem chung chuoi static)
#   [4b] co CFF: emu VAO THANG tung case (trang thai luc vao case tu deob_cff) -> chuoi + buffer + callsite
#   [4c] khong CFF: sweep emu tu entry toi dau moi basic block -> chuoi scalar static bo sot
# Thu tu nguoc voi O-MVLL (StringEncoding -> CFF -> BCF): go BCF -> CFF -> chuoi.
# Moi buoc emu chi them/sua khi CHUNG MINH duoc (duy nhat 1 dia chi/1 callsite khop); con lai giu static.
# ANNOTATE, KHONG PATCH.
# Chay:  python tool/deob_main.py <file.so> [entry] [--no-emu]   (thuong dung qua ./odeob deob)
# Danh gia toan corpus: eval/eval_all.py (goi run() o day).
import sys, os, time, json, hashlib, collections
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import deob_strings as D
import deob_cfbreak as CB
import detect_omvll as DT
import detect3 as DT3
import cc_eval as CC
import w10_emu_neon as E
import deob_cff as CF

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
    """chuoi duoi CFF: emu tu entry + VAO THANG moi case (trang thai luc vao case = MEET cac path toi,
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
    """Ham co StringEncoding nhung KHONG CFF: sweep (emu tu entry lai toi DAU MOI basic block roi chay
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

def main():
    a = sys.argv[1:]
    if a and a[0] == "--eval": sys.exit("danh gia toan corpus da tach sang eval/eval_all.py (chay bang eval/run_eval.sh)")
    if not a: print(__doc__ or "usage: deob_main.py <file.so> [entry] [--no-emu] | --eval"); return
    so = a[0]; entry = next((x for x in a[1:] if not x.startswith("--")), None)
    with D.open_so(so) as flat:
        run(flat, flat.getCurrentProgram(), entry, "--no-emu" not in a)

if __name__ == "__main__": main()
