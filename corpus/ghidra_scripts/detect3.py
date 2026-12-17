#!/usr/bin/env python3
# detect3.py --- Tuan D --- detector GOP cho ca 3 ky thuat O-MVLL tren 1 file .so:
#   StringEncoding        : luat Tuan 7 (detect_omvll: I3 AND (I1 OR I2) tren tung ham) + S1
#   ControlFlowBreaking   : wrapper 8 lenh nhay vao clone (deob_cfbreak.find_wrappers + resolve_target)
#   ControlFlowFlattening : dispatcher so sanh bien trang thai HANG (deob_cff.analyze: state0 la hang,
#                           >= 2 case khoi phuc duoc)
# Thu tu quet: BCF TRUOC (tao function cho real code ma Ghidra chua tao), roi moi quet StringEncoding va CFF
# tren MOI ham ke ca real code -- vi O-MVLL chay StringEncoding -> CFF -> BCF, ma chuoi va dispatcher
# nam trong real code chu khong nam trong wrapper.
# Chi DOC + tao function (khong annotate). Annotate la viec cua deob_main.
# Chay:  python ghidra_scripts/detect3.py <a.so> [b.so ...] [--json out.json]
import sys, os, json, time, hashlib
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import detect_omvll as DT
import deob_cfbreak as CB
import deob_cff as CF
import cc_eval as CC

TECHS = ("StringEncoding", "ControlFlowBreaking", "ControlFlowFlattening")
SHORT = {"StringEncoding": "str", "ControlFlowBreaking": "bcf", "ControlFlowFlattening": "fla"}

def _funcs(program, min_insns=0):
    L = program.getListing()
    for f in program.getFunctionManager().getFunctions(True):
        if f.isThunk() or f.isExternal(): continue
        if min_insns and len(list(L.getInstructions(f.getBody(), True))) < min_insns: continue
        yield f

def detect_program(flat, program):
    """Tra (report, objs). report: dict JSON-hoa duoc; objs: doi tuong Ghidra de deob_main dung lai."""
    t0 = time.perf_counter()
    # [A] ControlFlowBreaking
    cf = CB.analyze(flat, program); real_of = {}
    tx = program.startTransaction("detect3 cfbreak functions")
    try:
        for w in cf["wrappers"]:
            if w["real_entry"] is None: continue
            f, _ = CC.make_function_at(program, flat, w["real_entry"])
            if f is not None: real_of[w["func_name"]] = f
    finally:
        program.endTransaction(tx, True)
    alias = {f.getEntryPoint().getOffset(): name for name, f in real_of.items()}
    def label(f):
        a = alias.get(f.getEntryPoint().getOffset())
        return "%s (real code cua %s)" % (f.getName(), a) if a else f.getName()
    bcf = {"present": len(real_of) > 0,
           "wrappers": [{"func": w["func_name"], "wrapper": str(w["wrapper_addr"]),
                         "real_entry": str(w["real_entry"]) if w["real_entry"] is not None else None,
                         "note": w.get("unresolved") or w.get("warn")} for w in cf["wrappers"]]}
    # [B] StringEncoding (sau [A] de quet ca real code)
    s1 = list(DT.check_S1(program)); se_funcs, se_sus = [], []
    for f in _funcs(program):
        r = DT.scan_function(flat, program, f)
        if r is None: continue
        ind = [k for k in ("I1", "I2", "I3") if r[k]]
        if r["verdict"] == "DETECTED": se_funcs.append((f, {"func": label(f), "addr": r["addr"], "indicators": ind}))
        elif r["verdict"] == "SUSPECT": se_sus.append({"func": label(f), "addr": r["addr"], "indicators": ind})
    se = {"present": bool(s1 or se_funcs), "S1": s1, "functions": [x for _, x in se_funcs], "suspect": se_sus}
    # [C] ControlFlowFlattening
    cff_of, cff_rows = {}, []
    for f in _funcs(program, DT.MIN_INSNS):
        r = CF.analyze(flat, program, f)
        if r is None or "error" in r or len(r["cases"]) < 2: continue
        cff_of[f.getEntryPoint().getOffset()] = (f, r)
        cff_rows.append({"func": label(f), "addr": str(f.getEntryPoint()), "dispatcher": "0x%x" % r["head"],
                         "dispatcher_copies": len(r["heads"]), "state_reg": r["sreg"], "state0": "0x%08x" % r["state0"],
                         "cases": len(r["cases"]), "states": len(r["states"]),
                         "transitions": sum(len(v) for v in r["edges"].values()),
                         "fake_default": bool(r["default_blocks"]), "cc_recovered": CF.recovered_cc(r)["cc"]})
    fla = {"present": len(cff_rows) > 0, "functions": cff_rows}
    found = [t for t, v in zip(TECHS, (se, bcf, fla)) if v["present"]]
    report = {"verdict": "O-MVLL: " + " + ".join(found) if found else "CLEAN", "techniques_found": found,
              "StringEncoding": se, "ControlFlowBreaking": bcf, "ControlFlowFlattening": fla,
              "time_s": round(time.perf_counter() - t0, 3)}
    objs = {"real_of": real_of, "cf": cf, "se_funcs": [f for f, _ in se_funcs], "cff_of": cff_of}
    return report, objs

def format_report(path, rep):
    L = ["=" * 78, "%s" % path, "  KET LUAN: %s   (%.2fs)" % (rep["verdict"], rep["time_s"])]
    se, bcf, fla = rep["StringEncoding"], rep["ControlFlowBreaking"], rep["ControlFlowFlattening"]
    L.append("  [%s] StringEncoding" % ("X" if se["present"] else " "))
    for x in se["functions"]: L.append("        ham %-40s @%s  dau hieu %s" % (x["func"], x["addr"], "+".join(x["indicators"])))
    if se["S1"]: L.append("        S1: %s" % se["S1"])
    for x in se["suspect"]: L.append("        (nghi ngo, khong du luat) %s @%s %s" % (x["func"], x["addr"], "+".join(x["indicators"])))
    L.append("  [%s] ControlFlowBreaking" % ("X" if bcf["present"] else " "))
    for w in bcf["wrappers"]:
        L.append("        wrapper %s @%s -> real code @%s%s" % (w["func"], w["wrapper"], w["real_entry"] or "?",
                 "  (%s)" % w["note"] if w["note"] else ""))
    L.append("  [%s] ControlFlowFlattening" % ("X" if fla["present"] else " "))
    for x in fla["functions"]:
        L.append("        ham %-40s dispatcher %s (%d ban sao), bien trang thai %s, state0 %s" % (
            x["func"], x["dispatcher"], x["dispatcher_copies"], x["state_reg"], x["state0"]))
        L.append("            %d case, %d state, %d chuyen trang thai, DefaultCase gia: %s, CC khoi phuc %d" % (
            x["cases"], x["states"], x["transitions"], "co" if x["fake_default"] else "khong", x["cc_recovered"]))
    return "\n".join(L)

def sha256(p):
    with open(p, "rb") as fh: return hashlib.sha256(fh.read()).hexdigest()

def main():
    import deob_strings as D
    a = sys.argv[1:]; js = None
    if "--json" in a: i = a.index("--json"); js = a[i + 1]; a = a[:i] + a[i + 2:]
    if not a: print("usage: detect3.py <a.so> [b.so ...] [--json out.json]"); return
    out = []
    for so in a:
        with D.open_so(so) as flat:
            rep, _ = detect_program(flat, flat.getCurrentProgram())
        rep["file"], rep["sha256"] = so, sha256(so)
        print(format_report(so, rep)); out.append(rep)
    if js: json.dump(out, open(js, "w"), indent=1, ensure_ascii=False)

if __name__ == "__main__": main()
