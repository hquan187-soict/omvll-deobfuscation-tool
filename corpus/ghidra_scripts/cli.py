#!/usr/bin/env python3
# cli.py --- Tuan D --- MOT lenh cho ca cong cu (macOS truoc). Goi qua launcher `odeob` o goc repo.
#   odeob obfuscate <src.c> -o <out.so> [--str] [--bcf] [--fla] [--funcs f1,f2] [--opt -O2]
#   odeob detect <a.so> [b.so ...] [--json out.json]
#   odeob deob <a.so> [--entry ten_ham] [--no-emu] [--project DIR] [--json out.json]
#   odeob doctor                                  (kiem tra moi truong: Ghidra, Java, NDK, O-MVLL)
# obfuscate goi clang NDK + plugin O-MVLL voi config generic (env OMVLL_TECH/OMVLL_FUNCS), khong can Ghidra.
# detect/deob chay Ghidra headless qua pyghidra; deob chi ANNOTATE (comment, label, bookmark), khong patch byte.
import sys, os, json, argparse, subprocess, shutil, time
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
ROOT = os.path.dirname(os.path.dirname(HERE))        # . (cap nhat khi doi bo cuc thu muc)

def _env_paths():
    ndk = os.environ.get("ODEOB_NDK", os.path.expanduser("~/Library/Android/android-ndk-r29"))
    omvll = os.environ.get("ODEOB_OMVLL", os.path.join(ROOT, "omvll"))
    return {"clang": os.path.join(ndk, "toolchains/llvm/prebuilt/darwin-x86_64/bin/clang"),
            "plugin": os.path.join(omvll, "omvll-ndk.dylib"),
            "pylib": os.path.join(omvll, "Python-3.10.7/Lib"),
            "config": os.path.join(HERE, "omvll_generic_config.py"),
            "ghidra": os.environ.get("GHIDRA_INSTALL_DIR", "/opt/homebrew/opt/ghidra/libexec")}

# ------------------------------------------------------------------ obfuscate
def cmd_obfuscate(a):
    P = _env_paths(); tech = [t for t, on in (("str", a.str), ("bcf", a.bcf), ("fla", a.fla)) if on]
    if not tech: sys.exit("obfuscate: chon it nhat 1 ky thuat: --str (StringEncoding) --bcf (ControlFlowBreaking) --fla (ControlFlowFlattening)")
    for k in ("clang", "plugin", "config"):
        if not os.path.exists(P[k]): sys.exit("obfuscate: thieu %s: %s (xem `odeob doctor`)" % (k, P[k]))
    env = dict(os.environ, OMVLL_CONFIG=P["config"], OMVLL_PYTHONPATH=P["pylib"], OMVLL_TECH=",".join(tech),
               OMVLL_FUNCS=a.funcs or "")
    cmd = [P["clang"], "--target=" + a.target, "-fpass-plugin=" + P["plugin"], "-shared", a.opt, "-o", a.output] + a.sources
    print("[obfuscate] ky thuat=%s ham=%s\n  %s" % ("+".join(tech), a.funcs or "(moi ham)", " ".join(cmd)))
    r = subprocess.run(cmd, env=env)
    if r.returncode != 0: sys.exit(r.returncode)
    import detect3
    print("[obfuscate] OK %s  sha256=%s  %d byte" % (a.output, detect3.sha256(a.output), os.path.getsize(a.output)))

# ------------------------------------------------------------------ detect
def cmd_detect(a):
    import deob_strings as D, detect3
    out = []
    for so in a.files:
        if not os.path.isfile(so): print("[detect] bo qua (khong ton tai): %s" % so); continue
        with D.open_so(so) as flat:
            rep, _ = detect3.detect_program(flat, flat.getCurrentProgram())
        rep["file"], rep["sha256"] = so, detect3.sha256(so)
        print(detect3.format_report(so, rep)); out.append(rep)
    if len(out) > 1:
        print("=" * 78 + "\nTONG KET %d file:" % len(out))
        for r in out: print("  %-50s %s" % (os.path.basename(r["file"]), r["verdict"]))
    if a.json: json.dump(out, open(a.json, "w"), indent=1, ensure_ascii=False); print("[detect] JSON -> %s" % a.json)

# ------------------------------------------------------------------ deob
def _jsonable(x):
    if isinstance(x, dict): return {str(k): _jsonable(v) for k, v in x.items()}
    if isinstance(x, (list, tuple, set)): return [_jsonable(v) for v in x]
    if isinstance(x, (str, int, float, bool)) or x is None: return x
    return str(x)

def cmd_deob(a):
    import deob_strings as D, deob_main as M, deob_cff as CF
    so = a.file
    if not os.path.isfile(so): sys.exit("deob: khong thay file %s" % so)
    with D.open_so(so, a.project) as flat:
        program = flat.getCurrentProgram()
        out = M.run(flat, program, a.entry, not a.no_emu, True)
        af = program.getAddressFactory().getDefaultAddressSpace()
        print("=" * 78 + "\nKET QUA GO ROI: %s" % so)
        print("  ky thuat phat hien: %s" % (" + ".join(out["techs"]) or "khong co (CLEAN)"))
        for w in out["detect_report"]["ControlFlowBreaking"]["wrappers"]:
            print("  [BCF] %s: wrapper @%s -> real code @%s (da tao function + comment)" % (w["func"], w["wrapper"], w["real_entry"]))
        for k, (f, r) in out.get("_cff", {}).items():
            print("  [CFF] %s: khoi phuc may trang thai (%d case):" % (f.getName(), len(r["cases"])))
            print("        " + CF.describe(r).replace("\n", "\n        "))
        for x in out["recovered"]:
            print('  [STR] "%s"  buffer=%s  dung boi=%s@%s' % (D.esc(x["plain"]), x["buf"], x.get("callee") or "-", x.get("callsite") or "-"))
        if a.project: print("  annotation da luu vao project Ghidra: %s (mo bang Ghidra GUI)" % os.path.abspath(a.project))
    if a.json:
        keep = {k: out[k] for k in ("detect_report", "techs", "wrappers", "resolved", "cff", "time_s")}
        keep["strings"] = [{"text": x["plain"], "buffer": x["buf"], "callsite": x.get("callsite"), "callee": x.get("callee"),
                            "func": x.get("func"), "via": x.get("text_via") or x.get("buf_via") or "static"} for x in out["recovered"]]
        json.dump(_jsonable(keep), open(a.json, "w"), indent=1, ensure_ascii=False); print("[deob] JSON -> %s" % a.json)

# ------------------------------------------------------------------ doctor
def cmd_doctor(a):
    P = _env_paths(); ok = True
    def chk(name, cond, hint):
        nonlocal ok; ok &= bool(cond); print("  [%s] %-28s %s" % ("OK" if cond else "--", name, "" if cond else hint))
    print("odeob doctor (%s)" % sys.platform)
    chk("python >= 3.10", sys.version_info >= (3, 10), sys.version)
    try:
        import pyghidra; chk("pyghidra", True, "")
    except Exception as e: chk("pyghidra", False, "pip install pyghidra (%s)" % e)
    chk("GHIDRA_INSTALL_DIR", os.path.isdir(P["ghidra"]), "brew install ghidra, hoac dat GHIDRA_INSTALL_DIR")
    chk("JAVA_HOME / java", os.environ.get("JAVA_HOME") or shutil.which("java"), "cai JDK 21+")
    chk("clang NDK (obfuscate)", os.path.exists(P["clang"]), "dat ODEOB_NDK=<duong dan android-ndk-r29>")
    chk("plugin O-MVLL (obfuscate)", os.path.exists(P["plugin"]), "dat ODEOB_OMVLL=<thu muc chua omvll-ndk.dylib>")
    chk("Python lib cho O-MVLL", os.path.isdir(P["pylib"]), "can Python-3.10.7/Lib canh plugin")
    print("=> %s" % ("san sang" if ok else "thieu thanh phan (detect/deob chi can pyghidra+Ghidra+Java; obfuscate can NDK+O-MVLL)"))

def main(argv=None):
    ap = argparse.ArgumentParser(prog="odeob", description="Lam roi (O-MVLL), phat hien va go roi native Android arm64 .so")
    sp = ap.add_subparsers(dest="cmd", required=True)
    o = sp.add_parser("obfuscate", help="bien dich C -> .so arm64 co lam roi O-MVLL")
    o.add_argument("sources", nargs="+"); o.add_argument("-o", "--output", required=True)
    o.add_argument("--str", action="store_true", help="StringEncoding"); o.add_argument("--bcf", action="store_true", help="ControlFlowBreaking")
    o.add_argument("--fla", action="store_true", help="ControlFlowFlattening"); o.add_argument("--funcs", help="chi lam roi cac ham nay (phay)")
    o.add_argument("--opt", default="-O2"); o.add_argument("--target", default="aarch64-linux-android24")
    d = sp.add_parser("detect", help="quet 1 hay nhieu .so, bao ky thuat O-MVLL nao, o dau")
    d.add_argument("files", nargs="+"); d.add_argument("--json")
    g = sp.add_parser("deob", help="go roi + annotate 1 .so")
    g.add_argument("file"); g.add_argument("--entry", help="ten ham (mac dinh: moi ham detector bat)")
    g.add_argument("--no-emu", action="store_true", help="tat emulator (B4/CFF-emu/sweep)")
    g.add_argument("--project", help="luu project Ghidra da annotate vao thu muc nay"); g.add_argument("--json")
    sp.add_parser("doctor", help="kiem tra moi truong")
    a = ap.parse_args(argv)
    t0 = time.time()
    {"obfuscate": cmd_obfuscate, "detect": cmd_detect, "deob": cmd_deob, "doctor": cmd_doctor}[a.cmd](a)
    if a.cmd in ("detect", "deob"): sys.stderr.write("[odeob] %.1fs\n" % (time.time() - t0))

if __name__ == "__main__": main()
