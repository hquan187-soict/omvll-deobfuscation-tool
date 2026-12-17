#!/usr/bin/env python3
"""
deob_any.py -- chạy công cụ giảm rối (StringEncoding + ControlFlowBreaking) trên 1 file .so bất kỳ,
ghi kết quả vào một project Ghidra được GIỮ LẠI để mở xem trong GUI.

Dùng:  python demo/_lib/deob_any.py <file.so> <thư_mục_ra> [auto|strings|bcf]

Không viết lại thuật toán: chỉ gọi lại các hàm của tool gốc
  detect_omvll.scan_function   (phát hiện hàm có StringEncoding)
  deob_strings.analyze_strings / annotate
  deob_cfbreak.analyze / annotate_cfbreak
  cc_eval.count_cfg            (đếm khối + Cyclomatic Complexity)
Chiến lược: ANNOTATE, KHÔNG PATCH -> byte của file không đổi, project có 2 chương trình
  <tên>_BEFORE (chưa chú thích) và <tên>_AFTER (đã chú thích).
"""
import sys, os, shutil

if len(sys.argv) < 3:
    print(__doc__); sys.exit(2)

SO = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
MODE = sys.argv[3] if len(sys.argv) > 3 else "auto"
SCRIPTS = os.environ.get("DEMO_SCRIPTS") or os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tool")
)
sys.path.insert(0, SCRIPTS)

import deob_strings as DS
import deob_cfbreak as CF
import detect_omvll as DT
try:
    import cc_eval as CC
except Exception:
    CC = None

DO_STR = MODE in ("auto", "strings")
DO_BCF = MODE in ("auto", "bcf")

stem = os.path.splitext(os.path.basename(SO))[0]
PROJ = "deob_" + stem
BEFORE, AFTER = stem + "_BEFORE", stem + "_AFTER"

import pyghidra
try:
    started = pyghidra.started()
except Exception:
    started = False
if not started:
    pyghidra.start()
from ghidra.program.flatapi import FlatProgramAPI
mon = pyghidra.task_monitor()

os.makedirs(OUT, exist_ok=True)
for p in (os.path.join(OUT, PROJ + ".gpr"), os.path.join(OUT, PROJ + ".rep")):
    if os.path.isdir(p):
        shutil.rmtree(p, ignore_errors=True)
    elif os.path.exists(p):
        os.remove(p)

lines = []
def log(s=""):
    print(s)
    lines.append(s)

def load(project, label):
    ld = pyghidra.program_loader().project(project).source(SO).name(label)
    with ld.load() as lr:
        lr.save(mon)

log("=" * 72)
log("[deob] %s   (mode=%s)" % (SO, MODE))
log("=" * 72)

with pyghidra.open_project(OUT, PROJ, create=True) as project:
    load(project, BEFORE)
    with pyghidra.program_context(project, "/" + BEFORE) as prog:
        pyghidra.analyze(prog)
        prog.save("before (chua chu thich)", mon)

    load(project, AFTER)
    with pyghidra.program_context(project, "/" + AFTER) as prog:
        pyghidra.analyze(prog)
        flat = FlatProgramAPI(prog)
        fm = prog.getFunctionManager()
        funcs = [f for f in fm.getFunctions(True) if not f.isThunk() and not f.isExternal()]
        log("\nSố hàm (không tính thunk/external): %d" % len(funcs))

        # ---------- (1) StringEncoding ----------
        n_str = 0
        if DO_STR:
            log("\n[1] STRINGENCODING: tìm hàm có dấu vết (I3 và (I1 hoặc I2)) rồi giải mã chuỗi")
            for f in funcs:
                try:
                    r = DT.scan_function(flat, prog, f, skip_i4=True)
                except Exception as e:
                    log("    [warn] scan %s: %s" % (f.getName(), e)); continue
                if r is None or r["verdict"] != "DETECTED":
                    continue
                try:
                    res = DS.analyze_strings(flat, prog, f)
                    DS.annotate(flat, prog, res["recovered"])
                except Exception as e:
                    log("    [warn] giải mã %s: %s" % (f.getName(), e)); continue
                log("    hàm %-20s  khóa tìm được: %d  chuỗi khôi phục: %d"
                    % (f.getName(), len(res["keys"]), len(res["recovered"])))
                for rc in res["recovered"]:
                    log('        "%s"   buffer=%s   gọi %s' % (
                        DS.esc(rc["plain"]), rc["buf"] if rc["buf"] is not None else "(chưa xác định)",
                        rc["callee"] or "-"))
                n_str += len(res["recovered"])
            if n_str == 0:
                log("    (không khôi phục được chuỗi nào)")
        log("    => tổng chuỗi khôi phục: %d" % n_str)

        # ---------- (2) ControlFlowBreaking ----------
        n_w = 0
        if DO_BCF:
            log("\n[2] CONTROLFLOWBREAKING: tìm wrapper, tính real_entry, chú thích")
            res = CF.analyze(flat, prog)
            ws = res["wrappers"]
            n_w = len(ws)
            n_ann = CF.annotate_cfbreak(flat, prog, ws) if ws else 0
            log("    wrapper tìm thấy: %d (resolved=%d)   mục chú thích: %d"
                % (res["n_wrappers"], res["n_resolved"], n_ann))
            for w in ws:
                re_ = ("0x%x" % w["real_entry"].getOffset()) if w["real_entry"] is not None else "UNRESOLVED"
                log("    %-18s wrapper=0x%x  clone=0x%x  real_entry=%s"
                    % (w["func_name"], w["wrapper_addr"].getOffset(), w["clone_addr"].getOffset(), re_))
                if CC is not None and w["real_entry"] is not None:
                    try:
                        cw = CC.count_cfg(prog, w["wrapper_func"])
                        rf = fm.getFunctionAt(w["real_entry"]) or fm.getFunctionContaining(w["real_entry"])
                        log("        Ghidra thấy wrapper:   N=%d  E=%d  CC=%d" % (cw["N"], cw["E"], cw["cc"]))
                        if rf is not None:
                            cr = CC.count_cfg(prog, rf)
                            log("        Mã thật (real_entry):  N=%d  E=%d  CC=%d   (hàm %s)"
                                % (cr["N"], cr["E"], cr["cc"], rf.getName()))
                        else:
                            log("        (Ghidra chưa có hàm tại real_entry)")
                    except Exception as e:
                        log("        [warn] đếm CFG: %s" % e)
        prog.save("after annotate", mon)

log("\n" + "-" * 72)
log("TÓM TẮT: chuỗi khôi phục = %d ; wrapper BCF = %d" % (n_str, n_w))
rpt = os.path.join(OUT, "report.txt")
with open(rpt, "w") as fh:
    fh.write("\n".join(lines) + "\n")
log("Báo cáo văn bản : %s" % rpt)
log("Project Ghidra  : %s/%s.gpr" % (OUT, PROJ))
log("  gồm 2 chương trình: %s (chưa chú thích), %s (đã chú thích)" % (BEFORE, AFTER))
log("Lưu ý: tool KHÔNG sửa byte file .so; kết quả là chú thích/nhãn/bookmark trong project Ghidra.")
