#!/usr/bin/env python3
# eval_all.py --- danh gia pipeline deob_main tren TOAN corpus (33 .so khac nhau sau khi loc trung sha256):
# moi to hop {str, bcf, fla} (1, 2, 3 ky thuat) + clean + hard negative. In BANG 1..5 (+ ablation), ghi
# results/logs/wD_eval_rows.json. Chay tu thu muc corpus/ (duong dan build/..., manifest.json tuong doi):
#   cd corpus && ../venv/bin/python ../eval/eval_all.py        (hoac eval/run_eval.sh)
import sys, os, time, json, collections
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tool")); sys.path.insert(0, HERE)
import deob_strings as D
import detect3 as DT3
from detect3 import SHORT
from deob_main import run, sha256
from w6_eval import CLASS, norm, is_prefix, wilson
RESULTS = os.path.join(HERE, "..", "results", "logs")

# ------------------------------------------------------------------ danh gia toan corpus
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
    with open(os.path.join(RESULTS, "wD_eval_rows.json"), "w") as fh: json.dump({"rows": rows, "per_string": per_str, "dup": dup}, fh, indent=1, ensure_ascii=False)


if __name__ == "__main__": evaluate()
