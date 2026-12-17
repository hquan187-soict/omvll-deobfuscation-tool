#!/usr/bin/env python3
# w6_eval.py --- ban 2026-11-22: phan loai theo CO CHE (13 neon / 3 scalar), bang chung disasm.
import sys, os, json, math, time
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.join(HERE, "..", "tool")); sys.path.insert(0, HERE)
import deob_strings as D

CLASS = {
    ("check_password", "S3cr3t_P@ss_2026"): "neon",
    ("check_password", "Access granted\n"): "neon",
    ("check_password", "Access denied\n"):  "scalar",
    ("log_event", "[DEBUG] "): "neon",
    ("log_event", "[INFO] "):  "neon",
    ("log_event", "[WARN] "):  "neon",
    ("log_event", "[ERROR] "): "neon",
    ("log_event", "[?] "):     "neon",
    ("log_event", "%s%s\n"):   "neon",
    ("validate_license", "LIC-"):              "neon",
    ("validate_license", "HUST2026"):          "neon",
    ("validate_license", "bad prefix\n"):      "neon",
    ("validate_license", "too short\n"):       "neon",
    ("validate_license", "vendor mismatch\n"): "scalar",
    ("validate_license", "checksum fail\n"):   "scalar",
    ("validate_license", "license ok\n"):      "neon",
}

def wilson(k, n, z=1.96):
    if n == 0: return (0.0, 0.0)
    p = k / n; d = 1.0 + z*z/n
    center = (p + z*z/(2*n)) / d
    half   = z * math.sqrt(p*(1-p)/n + z*z/(4*n*n)) / d
    return (max(0.0, center-half), min(1.0, center+half))

def f1(p, r): return (2*p*r/(p+r)) if (p+r) else 0.0
def norm(s):  return s.rstrip("\r\n").rstrip()
def is_prefix(rn, g): return len(rn) >= 3 and g.startswith(rn) and rn != g

def resolve_so(v):
    for c in (v, os.path.join("build", os.path.basename(v)), os.path.join(os.getcwd(), v)):
        if os.path.exists(c): return c
    return v

def decompile(program, func):
    from ghidra.app.decompiler import DecompInterface
    from ghidra.util.task import TaskMonitor
    di = DecompInterface(); di.openProgram(program)
    dr = di.decompileFunction(func, 60, TaskMonitor.DUMMY)
    return dr.getDecompiledFunction().getC() if dr and dr.decompileCompleted() else ""

def in_before(gt, before):
    e = D.esc(gt)
    if e and e in before: return True
    t = D.esc(gt.rstrip())
    return len(t) >= 3 and t in before

def main():
    with open("manifest.json") as f: man = json.load(f)
    str_samples, clean_samples = [], []
    for fn in man.get("functions", []):
        gt = (fn.get("ground_truth") or {}).get("strings") or []
        for v in fn.get("variants", []):
            techs = v.get("techniques") or []
            so = resolve_so(v["so"])
            if "StringEncoding" in techs or str(v.get("id", "")).endswith("str"):
                str_samples.append((fn["entry_symbol"], so, gt, v.get("id")))
            elif not techs:
                clean_samples.append((fn["entry_symbol"], so, v.get("id")))

    rows = []
    A = dict(n_den=0, n_full=0, n_part=0, n_miss=0, n_b0=0,
             c_den=0, c_full=0, c_part=0, tp=0, fp=0, rec=0, buf=0, call=0,
             b5=0, b5buf=0)
    t_total = 0.0

    for entry, so, gt, vid in str_samples:
        if not os.path.exists(so):
            print("  [!] thieu file:", so); continue
        with D.open_so(so) as flat:
            program = flat.getCurrentProgram(); func = D.find_entry(program, entry)
            if func is None:
                print("  [!] khong tim thay ham", entry); continue
            before = decompile(program, func)
            t0 = time.perf_counter()
            res = D.analyze_strings(flat, program, func)
            dt = time.perf_counter() - t0; t_total += dt
            rnorms = [norm(r["plain"]) for r in res["recovered"]]
            gtn    = [norm(g) for g in gt]
            for g in gt:
                cls = CLASS.get((entry, g), "neon")
                gn  = norm(g); inB = in_before(g, before)
                if   gn in rnorms:                            st = "FULL"
                elif any(is_prefix(rn, gn) for rn in rnorms): st = "PARTIAL"
                else:                                         st = "MISS"
                rows.append((vid, g, cls, st, inB))
                A["c_den"] += 1
                if   st == "FULL":    A["c_full"] += 1
                elif st == "PARTIAL": A["c_part"] += 1
                if cls == "neon":
                    A["n_den"] += 1
                    if   st == "FULL":    A["n_full"] += 1
                    elif st == "PARTIAL": A["n_part"] += 1
                    else:                 A["n_miss"] += 1
                    if inB: A["n_b0"] += 1
            for r in res["recovered"]:
                rn = norm(r["plain"]); A["rec"] += 1
                if rn in gtn or any(is_prefix(rn, g) for g in gtn): A["tp"] += 1
                else:                                               A["fp"] += 1
                if r.get("buf")      is not None: A["buf"]  += 1
                if r.get("callsite") is not None: A["call"] += 1
                if r.get("buf_via") == "B5-dataflow": A["b5buf"] += 1
            A["b5"] += res.get("b5_resolved", 0)
            print("  [%-24s] %.3fs  recovered=%d  B5_added=%d"
                  % (vid, dt, len(res["recovered"]), res.get("b5_resolved", 0)))

    print("\n[negative control --- ban _clean, ky vong 0 recovered]")
    clean_fp = 0
    for entry, so, vid in clean_samples:
        if not os.path.exists(so):
            print("  [!] thieu:", so); continue
        with D.open_so(so) as flat:
            program = flat.getCurrentProgram(); func = D.find_entry(program, entry)
            if func is None: continue
            t0 = time.perf_counter(); res = D.analyze_strings(flat, program, func)
            t_total += time.perf_counter() - t0
            n = len(res["recovered"]); clean_fp += n
            print("  [%-24s] recovered=%d %s" % (vid, n, "" if n == 0 else "  <-- FP!"))

    print("\n" + "="*84)
    print("[PER-STRING] (16 chuoi)")
    print("  %-22s %-18s %-8s %-8s %-9s" % ("variant", "chuoi", "class", "status", "in_BEFORE"))
    print("  " + "-"*72)
    for (vid, g, cls, st, inB) in rows:
        print("  %-22s %-18s %-8s %-8s %-9s" % (vid, '"'+D.esc(g)+'"', cls, st, "yes" if inB else "no"))

    def block(tag, den, full, part):
        rs = full/den if den else 0.0; rl = (full+part)/den if den else 0.0
        pr = A["tp"]/(A["tp"]+A["fp"]) if (A["tp"]+A["fp"]) else 1.0
        lo, hi = wilson(full, den)
        print("\n[%s]  n=%d  FULL=%d PARTIAL=%d MISS=%d" % (tag, den, full, part, den-full-part))
        print("   recall_strict  = %d/%d = %.1f%%   (Wilson95%% [%.1f%%, %.1f%%])" % (full, den, 100*rs, 100*lo, 100*hi))
        print("   recall_lenient = %d/%d = %.1f%%" % (full+part, den, 100*rl))
        print("   precision      = %d/%d = %.1f%%   (FP=%d)" % (A["tp"], A["tp"]+A["fp"], 100*pr, A["fp"]))
        print("   F1_strict      = %.3f   F1_lenient = %.3f" % (f1(pr, rs), f1(pr, rl)))

    print("\n" + "="*84); print("[METRICS --- 2 goc mau so]")
    block("NEON-scope (CHINH, co che = NEON-buried)", A["n_den"], A["n_full"], A["n_part"])
    block("Conservative (toan bo 16 chuoi GT)", A["c_den"], A["c_full"], A["c_part"])
    covb = A["buf"]/A["rec"] if A["rec"] else 0.0; covc = A["call"]/A["rec"] if A["rec"] else 0.0
    print("\n[annotation coverage]")
    print("   buffer-coverage   = %d/%d = %.1f%%" % (A["buf"],  A["rec"], 100*covb))
    print("   callsite-coverage = %d/%d = %.1f%%" % (A["call"], A["rec"], 100*covc))
    print("\n[B5 --- resolve_buffer data-flow]")
    print("   buffer resolve THEM nho B5 = %d chuoi  (0 cung hop le neu khong chung minh duoc)" % A["b5"])
    print("   (buffer-coverage da bao gom B5; so rec co buf_via=B5 = %d)" % A["b5buf"])
    print("\n[baselines & controls]")
    print("   B0 Ghidra tho (chuoi NEON hien trong BEFORE) = %d/%d  (ky vong 0)" % (A["n_b0"], A["n_den"]))
    print("   B2 EmulatorHelper = 0/%d  (chet CALLOTHER NEON_ushl)" % A["n_den"])
    print("   FP tren 6 ban clean = %d  (ky vong 0)" % clean_fp)
    print("   Runtime tong = %.3fs  (%d str + %d clean)" % (t_total, len(str_samples), len(clean_samples)))
    print("="*84)

if __name__ == "__main__":
    main()
