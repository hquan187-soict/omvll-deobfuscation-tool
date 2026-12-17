#!/usr/bin/env python3
"""
add_clean.py -- thêm một chương trình đối chứng (bản sạch) vào project Ghidra đã có.

Dùng: python add_clean.py <file.so> <thư_mục_project> <tên_project> <nhãn_chương_trình>
"""
import sys, os

if len(sys.argv) < 5:
    print(__doc__); sys.exit(2)

SO = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
PROJ = sys.argv[3]
LABEL = sys.argv[4]

import pyghidra
try:
    started = pyghidra.started()
except Exception:
    started = False
if not started:
    pyghidra.start()
mon = pyghidra.task_monitor()

with pyghidra.open_project(OUT, PROJ, create=False) as project:
    ld = pyghidra.program_loader().project(project).source(SO).name(LABEL)
    with ld.load() as lr:
        lr.save(mon)
    with pyghidra.program_context(project, "/" + LABEL) as prog:
        pyghidra.analyze(prog)
        prog.save("ban sach (doi chung)", mon)

print("Da them chuong trinh '%s' vao project %s/%s.gpr" % (LABEL, OUT, PROJ))
