#!/usr/bin/env python3
# cli.py --- Goi qua launcher o goc repo.
#   odeob obfuscate <src.c> -o <out.so> [--str] [--bcf] [--fla] [--funcs f1,f2] [--opt -O2]
#   odeob detect <a.so> [b.so ...] [--json out.json]
#   odeob deob <a.so> [--entry ten_ham] [--no-emu] [--project DIR] [--json out.json]
#   odeob doctor                                  (kiem tra moi truong: Ghidra, Java, NDK, O-MVLL)
# obfuscate goi clang NDK + plugin O-MVLL voi config generic (env OMVLL_TECH/OMVLL_FUNCS), khong can Ghidra.
# detect/deob chay Ghidra headless qua pyghidra; deob chi ANNOTATE (comment, label, bookmark), khong patch byte.
import sys, os, json, argparse, re, subprocess, time
from pathlib import Path
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
ROOT = os.path.dirname(HERE)                         # goc repo (tool/ nam ngay duoi)
WINDOWS_HINT = "O-MVLL 1.9.1 khong co ban Windows. Dung WSL de chay obfuscate."
GHIDRA_MARKER = "Ghidra/application.properties"

def _version_key(path):
    return tuple(map(int, re.findall(r"\d+", path.name)))

def _find_ghidra():
    if os.environ.get("GHIDRA_INSTALL_DIR"):
        return os.environ["GHIDRA_INSTALL_DIR"]
    if sys.platform == "darwin":
        fixed = (Path("/opt/homebrew/opt/ghidra/libexec"), Path("/usr/local/opt/ghidra/libexec"))
        roots = ()
    elif sys.platform == "win32":
        fixed, roots = (), (Path("C:/"), Path.home())
    else:
        fixed, roots = (Path("/opt/ghidra"), Path("/usr/share/ghidra")), (Path.home(),)
    for path in fixed:
        if (path / GHIDRA_MARKER).is_file():
            return str(path)
    for root in roots:
        valid = (p for p in root.glob("ghidra*") if (p / GHIDRA_MARKER).is_file())
        latest = max(valid, key=_version_key, default=None)
        if latest:
            return str(latest)
    return ""

def _configure_ghidra():
    ghidra = _find_ghidra()
    if ghidra:
        os.environ["GHIDRA_INSTALL_DIR"] = ghidra
    if sys.platform == "darwin" and not os.environ.get("JAVA_HOME") and os.access("/usr/libexec/java_home", os.X_OK):
        result = subprocess.run(["/usr/libexec/java_home"], capture_output=True, text=True)
        if result.returncode == 0 and result.stdout.strip():
            os.environ["JAVA_HOME"] = result.stdout.strip()

def _java_version():
    home = os.environ.get("JAVA_HOME")
    java = "java.exe" if sys.platform == "win32" else "java"
    if home:
        java = Path(home) / "bin" / java
    try:
        result = subprocess.run([java, "-version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, errors="replace")
    except OSError:
        return "", 0
    match = re.search(r'\bversion\s+"((\d+)[^"]*)"', result.stdout)
    return (match[1], int(match[2])) if result.returncode == 0 and match else ("", 0)

def _ndk_dir():
    if os.environ.get("ODEOB_NDK"):
        return Path(os.environ["ODEOB_NDK"])
    home = Path.home()
    if sys.platform == "darwin":
        return home / "Library/Android/android-ndk-r29"
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", home / "AppData/Local")) / "Android/Sdk/ndk"
        fallback = base / "29.*"
    else:
        base, fallback = home / "Android/Sdk/ndk", home / "android-ndk-r29"
    return max((p for p in base.glob("29.*") if p.is_dir()), key=_version_key, default=fallback)

def _env_paths():
    host = {"darwin": "darwin-x86_64", "win32": "windows-x86_64"}.get(sys.platform, "linux-x86_64")
    clang = "clang.exe" if sys.platform == "win32" else "clang"
    omvll = os.environ.get("ODEOB_OMVLL", os.path.join(ROOT, "omvll"))
    plugin = "omvll-ndk.dylib" if sys.platform == "darwin" else "omvll-ndk.so"
    return {"clang": str(_ndk_dir() / "toolchains/llvm/prebuilt" / host / "bin" / clang),
            "plugin": os.environ.get("ODEOB_OMVLL_PLUGIN") or os.path.join(omvll, plugin),
            "pylib": os.path.join(omvll, "Python-3.10.7/Lib"),
            "config": os.path.join(HERE, "omvll_generic_config.py")}

# ------------------------------------------------------------------ obfuscate
def cmd_obfuscate(a):
    if sys.platform == "win32":
        sys.exit("obfuscate: " + WINDOWS_HINT)
    P = _env_paths(); tech = [t for t, on in (("str", a.str), ("bcf", a.bcf), ("fla", a.fla)) if on]
    if not tech: sys.exit("obfuscate: chon it nhat 1 ky thuat: --str (StringEncoding) --bcf (ControlFlowBreaking) --fla (ControlFlowFlattening)")
    for k in ("clang", "plugin", "config"):
        if not os.path.isfile(P[k]): sys.exit("obfuscate: thieu %s: %s (xem `odeob doctor`)" % (k, P[k]))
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
    ok = True
    def chk(name, cond, hint):
        nonlocal ok; ok &= bool(cond); print("  [%s] %-28s %s" % ("OK" if cond else "--", name, "" if cond else hint))
    system = {"darwin": "macOS", "linux": "Linux", "win32": "Windows"}.get(sys.platform, sys.platform)
    print("odeob doctor (%s)" % system)
    chk("python >= 3.10", sys.version_info >= (3, 10), sys.version)
    try:
        import pyghidra; chk("pyghidra", True, "")
    except Exception as e: chk("pyghidra", False, "pip install pyghidra (%s)" % e)
    ghidra = os.environ.get("GHIDRA_INSTALL_DIR", "")
    chk("GHIDRA_INSTALL_DIR = " + ghidra, ghidra and (Path(ghidra) / GHIDRA_MARKER).is_file(),
        "dat GHIDRA_INSTALL_DIR den thu muc chua " + GHIDRA_MARKER)
    version, major = _java_version()
    chk("Java " + (version or "(khong tim thay)"), major >= 21,
        "cai JDK 21+ va kiem tra JAVA_HOME / PATH")
    if sys.platform == "win32":
        print("  [--] obfuscate: " + WINDOWS_HINT)
        print("=> detect/deob: " + ("san sang" if ok else "thieu thanh phan"))
        return
    P = _env_paths()
    chk("clang NDK (obfuscate)", os.path.isfile(P["clang"]), "dat ODEOB_NDK=<duong dan android-ndk-r29>")
    chk("plugin O-MVLL (obfuscate)", os.path.isfile(P["plugin"]), "dat ODEOB_OMVLL_PLUGIN=<duong dan file> (%s)" % P["plugin"])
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
    if a.cmd != "obfuscate":
        _configure_ghidra()
    t0 = time.time()
    {"obfuscate": cmd_obfuscate, "detect": cmd_detect, "deob": cmd_deob, "doctor": cmd_doctor}[a.cmd](a)
    if a.cmd in ("detect", "deob"): sys.stderr.write("[odeob] %.1fs\n" % (time.time() - t0))

if __name__ == "__main__": main()
