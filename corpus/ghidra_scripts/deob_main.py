#!/usr/bin/env python3
# deob_main.py --- Tuan 12 --- 1 entry cho ca tool: detect -> deob_cfbreak -> deob_strings -> B4 verify.
# Thu tu: O-MVLL ma chuoi truoc, be luong sau, nen deob nguoc lai: go CF truoc (tim real code cua ham
# bi nhan ban), roi moi giai chuoi tren real code. B4 (emulator + userop NEON) chi XAC NHAN / BO SUNG:
#   - rec buf=None  -> emu ghi DUNG chuoi static vao DUY NHAT 1 dia chi .bss -> buf (B4-emu)
#   - rec PARTIAL   -> emu tai CUNG buffer ra chuoi bat dau bang chuoi static -> text day du (B4-emu)
#   - moi truong hop khac giu nguyen static (precision > coverage). ANNOTATE, KHONG PATCH.
# Chay:  python ghidra_scripts/deob_main.py <file.so> [entry] [--no-emu]
#        python ghidra_scripts/deob_main.py --eval            (toan corpus + combo, bang so lieu cuoi)
import sys, os, time, json, hashlib, collections
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import deob_strings as D
import deob_cfbreak as CB
import detect_omvll as DT
import cc_eval as CC
import w10_emu_neon as E
import deob_cff as CF
from w6_eval import CLASS, norm, is_prefix, wilson

COMBO = [("validate_license", "build/libvalidate_license_combo.so", "validate_license_combo",
          ["StringEncoding", "ControlFlowBreaking"])] + \
        [(fn, "build/lib%s_fla.so" % fn, "%s_fla" % fn, ["ControlFlowFlattening"])        # Tuan C
         for fn in ("vending_fsm", "classify_number", "sum_digits_checksum", "validate_license")]

def detect(flat, program):
    s1 = DT.check_S1(program); funcs = []
    for f in program.getFunctionManager().getFunctions(True):
        if f.isThunk() or f.isExternal(): continue
        r = DT.scan_function(flat, program, f)
        if r is not None: funcs.append((f, r))
    det = [f for f, r in funcs if r["verdict"] == "DETECTED"]
    return {"S1": list(s1), "detected": det,
            "verdict": "DETECTED" if (s1 or det) else
                       ("SUSPECT" if any(r["verdict"] == "SUSPECT" for _, r in funcs) else "CLEAN")}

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

def run(flat, program, entry=None, use_emu=True, annotate=True, log=print):
    t0 = time.perf_counter(); out = {}
    # [1] detect
    d = detect(flat, program); out["detect"] = d["verdict"]
    log("[1] detect: %s  S1=%s  DETECTED funcs=%s" % (d["verdict"], d["S1"], [f.getName() for f in d["detected"]]))
    # [2] ControlFlowBreaking: wrapper -> real_entry (tao function neu Ghidra chua tao)
    cf = CB.analyze(flat, program); real_of = {}
    tx = program.startTransaction("deob_main cfbreak")
    try:
        for w in cf["wrappers"]:
            if w["real_entry"] is None: continue
            f, created = CC.make_function_at(program, flat, w["real_entry"])
            if f is not None: real_of[w["func_name"]] = f
    finally:
        program.endTransaction(tx, True)
    if annotate and cf["wrappers"]: CB.annotate_cfbreak(flat, program, cf["wrappers"])
    out["wrappers"], out["resolved"] = cf["n_wrappers"], cf["n_resolved"]
    log("[2] cfbreak: wrappers=%d resolved=%d  %s" % (cf["n_wrappers"], cf["n_resolved"],
        ", ".join("%s->%s" % (k, v.getEntryPoint()) for k, v in real_of.items())))
    # [3] chon ham de giai chuoi: entry (qua real_of neu la wrapper) hoac moi ham detector bat + real code
    if entry:
        f = real_of.get(entry) or D.find_entry(program, entry); targets = [f] if f else []
    else:
        seen, targets = set(), []
        for f in list(d["detected"]) + list(real_of.values()):
            if f.getEntryPoint().getOffset() not in seen:
                seen.add(f.getEntryPoint().getOffset()); targets.append(f)
    # [3b] CFF (Tuan C): O-MVLL chay StringEncoding -> CFF -> BCF, nen sau khi go BCF thi khoi phuc
    # may trang thai CFF (chi annotate, khong doi dia chi code -> buoc chuoi phia sau khong bi anh huong).
    cff_scope = targets if entry else [f for f in program.getFunctionManager().getFunctions(True)
        if not f.isThunk() and not f.isExternal() and len(list(program.getListing().getInstructions(f.getBody(), True))) >= 10]
    out["cff"] = []
    for f in cff_scope:
        r = CF.analyze(flat, program, f)
        if r is None or "error" in r or not r["cases"]: continue
        if annotate: CF.annotate(flat, program, f, r)
        out["cff"].append({"func": f.getName(), "cases": len(r["cases"]), "edges": sum(len(v) for v in r["edges"].values()),
                           "fake_default": bool(r["default_blocks"]), "cc": CF.recovered_cc(r)["cc"]})
        log("[3b] CFF %s: dispatcher@0x%x state=%s cases=%d fake_default=%s CC_rec=%d" % (f.getName(), r["head"], r["sreg"],
            len(r["cases"]), bool(r["default_blocks"]), CF.recovered_cc(r)["cc"]))
    # [4] strings + [5] B4
    out["recovered"], out["b4"] = [], collections.Counter()
    for f in targets:
        res = D.analyze_strings(flat, program, f)
        if use_emu: out["b4"] += b4_verify(program, f, res)
        if annotate: D.annotate(flat, program, res["recovered"])
        for r in res["recovered"]: r["func"] = f.getName()
        out["recovered"] += res["recovered"]
    out["time_s"] = time.perf_counter() - t0
    log("[3] strings on %s:" % [f.getName() for f in targets])
    for r in out["recovered"]:
        via = "/".join(x for x in (r.get("buf_via"), r.get("text_via"), r.get("call_via") and "call:B4") if x)
        log('    "%s"  buf=%s%s  call=%s(%s)  B4=%s' % (D.esc(r["plain"]), r["buf"], " (%s)" % via if via else "",
            r.get("callee") or "-", r.get("callsite") or "-", r.get("b4", "-")))
    log("[SUMMARY] detect=%s wrappers=%d/%d cff=%d strings=%d buf=%d/%d time=%.2fs"
        % (out["detect"], out["resolved"], out["wrappers"], len(out["cff"]), len(out["recovered"]),
           sum(1 for r in out["recovered"] if r["buf"] is not None), len(out["recovered"]), out["time_s"]))
    return out

def sha256(p):
    with open(p, "rb") as fh: return hashlib.sha256(fh.read()).hexdigest()

def evaluate():
    man = json.load(open("manifest.json")); samples = []
    for fn in man["functions"]:
        for v in fn["variants"]:
            samples.append((fn["entry_symbol"], v["so"], v["id"], v.get("techniques") or [],
                            (fn.get("ground_truth") or {}).get("strings") or []))
    gt_of = {fn["entry_symbol"]: fn["ground_truth"]["strings"] for fn in man["functions"]}
    for e, so, vid, t in COMBO: samples.append((e, so, vid, t, gt_of[e]))
    print("=" * 96); print("[deob_main --eval] run_utc=%s" % time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    print("=" * 96)
    rows, per_str, A = [], [], collections.Counter()
    for entry, so, vid, techs, gt in samples:
        print("\n### %s (%s) techniques=%s" % (vid, so, techs))
        with D.open_so(so) as flat:
            program = flat.getCurrentProgram()
            # ablation chi cho mau co CFBreak: deob_strings THANG tren symbol (khong qua buoc cfbreak)
            abl = None
            if "ControlFlowBreaking" in techs and "StringEncoding" in techs:
                fw = D.find_entry(program, entry)
                abl = len(D.analyze_strings(flat, program, fw)["recovered"]) if fw else 0
            out = run(flat, program, entry, True, True, log=lambda s: print("    " + s))
        is_obf = bool(techs)
        rn = [norm(r["plain"]) for r in out["recovered"]]
        rn_static = [norm(r.get("plain_static", r["plain"])) for r in out["recovered"]]
        str_gt = gt if "StringEncoding" in techs else []
        for g in str_gt:
            cls = CLASS.get((entry, g), "neon"); gn = norm(g)
            def st_of(lst):
                return "FULL" if gn in lst else ("PARTIAL" if any(is_prefix(x, gn) for x in lst) else "MISS")
            per_str.append((vid, g, cls, st_of(rn_static), st_of(rn)))
        tp = sum(1 for x in rn if any(x == norm(g) or is_prefix(x, norm(g)) for g in str_gt))
        rows.append({"id": vid, "obf": is_obf, "techs": techs, "detect": out["detect"],
                     "wrappers": out["wrappers"], "resolved": out["resolved"], "rec": len(rn),
                     "tp": tp, "fp": len(rn) - tp, "buf": sum(1 for r in out["recovered"] if r["buf"] is not None),
                     "buf_b4": sum(1 for r in out["recovered"] if r.get("buf_via") == "B4-emu"),
                     "call": sum(1 for r in out["recovered"] if r.get("callsite") is not None),
                     "b4": dict(out["b4"]), "abl_no_cf": abl, "cff": out["cff"], "t": round(out["time_s"], 2), "sha256": sha256(so)})
    # ---------- bang so lieu ----------
    print("\n" + "=" * 96); print("[BANG 1] theo bien the (n = %d .so)" % len(rows))
    print("  %-26s %-9s %-8s %-5s %-7s %-5s %-4s %-7s %-6s %-6s" % ("variant", "detect", "wrap", "cff", "str", "FP", "buf", "buf_B4", "call", "t(s)"))
    for r in rows:
        print("  %-26s %-9s %-8s %-5s %-7s %-5d %-4d %-7d %-6d %-6.2f" % (r["id"], r["detect"], "%d/%d" % (r["resolved"], r["wrappers"]),
              ",".join(str(c["cases"]) for c in r["cff"]) or "-",
              "%d" % r["rec"], r["fp"], r["buf"], r["buf_b4"], r["call"], r["t"]))
    print("\n[BANG 2] tung chuoi GT (static truoc B4 -> sau B4)")
    for vid, g, cls, s0, s1 in per_str:
        print("  %-24s %-20s %-7s %-8s -> %-8s" % (vid, '"%s"' % D.esc(g), cls, s0, s1))
    def recall(var_filter, cls_filter, idx):
        sel = [p for p in per_str if var_filter(p[0]) and cls_filter(p[2])]
        full = sum(1 for p in sel if p[idx] == "FULL"); part = sum(1 for p in sel if p[idx] == "PARTIAL")
        return full, part, len(sel)
    print("\n[BANG 3] metric (mau so ghi ro)")
    for tag, vf in (("3 _str", lambda v: v.endswith("_str")), ("combo", lambda v: v.endswith("_combo"))):
        for ctag, cf in (("NEON", lambda c: c == "neon"), ("tat ca GT", lambda c: True)):
            for i, mode in ((3, "static"), (4, "static+B4")):
                f, p, n = recall(vf, cf, i); lo, hi = wilson(f, n)
                print("  %-7s %-10s %-10s recall_strict=%d/%d=%.1f%% (Wilson95 [%.1f%%,%.1f%%])  lenient=%d/%d"
                      % (tag, ctag, mode, f, n, 100.0 * f / n if n else 0, 100 * lo, 100 * hi, f + p, n))
    obf = [r for r in rows if r["obf"]]; cln = [r for r in rows if not r["obf"]]
    tpn = sum(r["tp"] for r in rows); fpn = sum(r["fp"] for r in rows)
    print("  precision chuoi (moi bien the) = %d/%d  FP=%d" % (tpn, tpn + fpn, fpn))
    se = [r for r in rows if "StringEncoding" in r["techs"]]; bo = [r for r in obf if r not in se]
    print("  detector (chi dau StringEncoding, Tuan 7'): co StringEncoding DETECTED %d/%d ; khong-StringEncoding (BCF/CFF) DETECTED %d/%d"
          " (ngoai thiet ke) ; clean CLEAN %d/%d" % (sum(1 for r in se if r["detect"] == "DETECTED"), len(se),
          sum(1 for r in bo if r["detect"] == "DETECTED"), len(bo), sum(1 for r in cln if r["detect"] == "CLEAN"), len(cln)))
    print("  muc file 'co O-MVLL' = detector DETECTED HOAC wrapper CFBreak>0 HOAC dispatcher CFF: obf %d/%d ; clean bao nham %d/%d"
          % (sum(1 for r in obf if r["detect"] == "DETECTED" or r["wrappers"] > 0 or r["cff"]), len(obf),
             sum(1 for r in cln if r["detect"] == "DETECTED" or r["wrappers"] > 0 or r["cff"]), len(cln)))
    ff = [r for r in rows if "ControlFlowFlattening" in r["techs"]]; nf = [r for r in rows if r not in ff]
    print("  CFF: khoi phuc dispatcher %d/%d mau _fla (co DefaultCase-gia %d) ; dispatcher tren %d .so khong CFF = %d"
          % (sum(1 for r in ff if r["cff"]), len(ff), sum(1 for r in ff if r["cff"] and r["cff"][0]["fake_default"]),
             len(nf), sum(len(r["cff"]) for r in nf)))
    cfs = [r for r in rows if "ControlFlowBreaking" in r["techs"]]
    print("  cfbreak: wrapper resolve %d/%d tren %d mau co CFBreak ; wrapper tren clean = %d" %
          (sum(r["resolved"] for r in cfs), sum(r["wrappers"] for r in cfs), len(cfs), sum(r["wrappers"] for r in cln)))
    sr = [r for r in rows if "StringEncoding" in r["techs"]]
    print("  buffer: %d/%d rec (B4 them %d) ; callsite %d/%d" % (sum(r["buf"] for r in sr), sum(r["rec"] for r in sr),
          sum(r["buf_b4"] for r in sr), sum(r["call"] for r in sr), sum(r["rec"] for r in sr)))
    b4 = collections.Counter()
    for r in sr: b4.update(r["b4"])
    print("  B4 verdict tong: %s" % dict(b4))
    for r in rows:
        if r["abl_no_cf"] is not None:
            print("  ablation %s: deob_strings KHONG qua cfbreak = %d chuoi ; pipeline day du = %d chuoi" % (r["id"], r["abl_no_cf"], r["rec"]))
    print("  runtime tong (pipeline, khong tinh auto-analysis) = %.2fs" % sum(r["t"] for r in rows))
    print("=" * 96)
    with open("w12_eval_rows.json", "w") as fh: json.dump({"rows": rows, "per_string": per_str}, fh, indent=1, ensure_ascii=False)

def main():
    a = sys.argv[1:]
    if a and a[0] == "--eval": evaluate(); return
    if not a: print(__doc__ or "usage: deob_main.py <file.so> [entry] [--no-emu] | --eval"); return
    so = a[0]; entry = next((x for x in a[1:] if not x.startswith("--")), None)
    with D.open_so(so) as flat:
        run(flat, flat.getCurrentProgram(), entry, "--no-emu" not in a)

if __name__ == "__main__": main()
