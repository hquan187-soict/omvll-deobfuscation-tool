#!/usr/bin/env python3
# wC_dissect.py --- phan tich CFF cua O-MVLL tren binary (disasm + CFG + decompile). Chi DOC.
import sys, os
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.join(HERE, "..", "tool")); sys.path.insert(0, HERE)
import deob_strings as D, cc_eval as CC
so, entry = sys.argv[1], sys.argv[2]
with D.open_so(so) as flat:
    p = flat.getCurrentProgram(); f = D.find_entry(p, entry)
    print("=== %s %s entry=%s body=%s" % (so, entry, f.getEntryPoint(), f.getBody()))
    for ins in p.getListing().getInstructions(f.getBody(), True):
        refs = ",".join("%s[%s]" % (r.getToAddress(), r.getReferenceType()) for r in ins.getReferencesFrom())
        print("  %s  %-36s %s" % (ins.getAddress(), ins, refs))
    print("=== CFG:", CC.count_cfg(p, f) if hasattr(CC, "count_cfg") else "n/a")
    from ghidra.app.decompiler import DecompInterface
    from ghidra.util.task import TaskMonitor
    di = DecompInterface(); di.openProgram(p)
    print(di.decompileFunction(f, 60, TaskMonitor.DUMMY).getDecompiledFunction().getC())
