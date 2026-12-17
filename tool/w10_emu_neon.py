#!/usr/bin/env python3
# w10_emu_neon.py --- B4: PoC userop NEON cho PcodeEmulator + kiem chung cheo.
# - Kiem ke (w10b4_probe_api.log): CALLOTHER DUY NHAT trong 3 ham _str la NEON_ushl
#   (uzp1/xtn2/eor v/mov v.S[] da co p-code san trong Ghidra 12.1.3).
# - Ta viet NEON_ushl bang Python, dong goi thanh PcodeUseropLibrary (JPype @JImplements),
#   COMPOSE voi library mac dinh cua emulator, va cho PcodeExecutor dispatch CALLOTHER vao do.
# - Voi moi chuoi deob_strings giai TINH (rec), emulate CO HUONG tu entry toi callsite
#   tieu thu chuoi (hoac store dau tien vao buffer), .bss=0 (guard=0), roi doc buffer.
# - So emu vs static: hai co che doc lap (thuc thi lenh that vs reimplement XOR + khoa mov/movk).
# - Doi chung (ablation): cung vong lap nhung KHONG co userop -> phai chet o NEON_ushl.
# CHI DOC + emulate tren state rieng; KHONG patch, KHONG annotate program.
import sys, os, time, json, collections
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import deob_strings as D

SAMPLES = [("build/libcheck_password_str.so", "check_password"),
           ("build/liblog_event_str.so", "log_event"),
           ("build/libvalidate_license_str.so", "validate_license")]
STACK_TOP, RET_SENTINEL, MAX_STEPS, MAX_STR = 0x7fff0000, 0xdead0000, 4000, 96

# ---------- ngu nghia USHL (Arm ARM, "USHL (register)", vector) -- thuan Python ----------
def ushl_lanes(vn, vm, esize):
    """vn, vm: bytes 16B little-endian; esize: so byte/phan tu. Tra bytes 16B."""
    bits, mask, out = esize * 8, (1 << (esize * 8)) - 1, bytearray()
    for e in range(len(vn) // esize):
        a = int.from_bytes(vn[e*esize:(e+1)*esize], "little")
        sh = vm[e*esize]                       # chi byte thap cua phan tu Vm, co dau
        sh = sh - 256 if sh >= 128 else sh
        if sh >= 0: r = (a << sh) & mask if sh < bits else 0
        else:       r = a >> (-sh) if -sh < bits else 0
        out += r.to_bytes(esize, "little")
    return bytes(out)

def _selfcheck():
    v = (0x1122334455667788).to_bytes(8, "little") * 2
    assert ushl_lanes(v, bytes([8]) + bytes(15), 8)[:8] == (0x2233445566778800).to_bytes(8, "little")
    assert ushl_lanes(v, bytes(8) + bytes([0xf8]) + bytes(7), 8)[8:] == (0x0011223344556677).to_bytes(8, "little")
    assert ushl_lanes(v, bytes([64]) + bytes(15), 8)[:8] == bytes(8)          # shift >= esize -> 0
    assert ushl_lanes(bytes(range(16)), bytes([1]) * 16, 1) == bytes((i << 1) & 0xff for i in range(16))
_selfcheck()

def make_neon_library(stats):
    """Tao PcodeUseropLibrary (Java interface) chua dung 1 userop NEON_ushl, viet bang Python."""
    import jpype
    from java.util import HashMap
    JByteArr = jpype.JArray(jpype.JByte)

    def to_py(b): return bytes((x & 0xff) for x in b)
    def to_j(b):  return JByteArr([x - 256 if x >= 128 else x for x in b])

    @jpype.JImplements("ghidra.pcode.exec.PcodeUseropLibrary$PcodeUseropDefinition")
    class UshlDef:
        def __init__(self): self.lib = None
        @jpype.JOverride
        def getName(self): return "NEON_ushl"
        @jpype.JOverride
        def getInputCount(self): return -1
        @jpype.JOverride
        def execute(self, executor, library, *rest):
            # 2 chu ky: (executor, library, op) | (executor, library, op, outVar, inVars)
            op = rest[0]
            st = executor.getState()
            from ghidra.pcode.exec import PcodeExecutorStatePiece
            R = PcodeExecutorStatePiece.Reason.EXECUTE_READ
            vn = to_py(st.getVar(op.getInput(1), R)); vm = to_py(st.getVar(op.getInput(2), R))
            esize = 8
            if op.getNumInputs() > 3 and op.getInput(3).isConstant():
                esize = int(op.getInput(3).getOffset())
            res = ushl_lanes(vn, vm, esize)
            st.setVar(op.getOutput(), to_j(res[:op.getOutput().getSize()]))
            stats["ushl_calls"] += 1
            if stats["ushl_calls"] == 1:
                stats["first_op"] = str(op)
        @jpype.JOverride
        def canInlinePcode(self): return False
        @jpype.JOverride
        def getDefiningLibrary(self): return self.lib
        @jpype.JOverride
        def getJavaMethod(self): return None
        @jpype.JOverride
        def getOutputType(self): return JByteArr.class_
        @jpype.JOverride
        def hasSideEffects(self): return False
        @jpype.JOverride
        def isFunctional(self): return True
        @jpype.JOverride
        def modifiesContext(self): return False

    @jpype.JImplements("ghidra.pcode.exec.PcodeUseropLibrary")
    class NeonLib:
        def __init__(self):
            self.d = UshlDef(); self.m = HashMap(); self.m.put("NEON_ushl", self.d)
        @jpype.JOverride
        def getUserops(self): return self.m

    lib = NeonLib(); lib.d.lib = lib
    return lib

def classify(sp, ep, buf, written):
    """So static (sp, buf) voi emu (ep = chuoi tai buf; written = moi chuoi emu ghi vao .bss)."""
    locs = [a for a, t in written if t == sp or (t.startswith(sp) and len(sp) >= 3)]
    if buf is not None:
        if ep == sp: return "AGREE"
        if ep.startswith(sp) and len(sp) >= 3: return "EMU-EXTENDS"
        others = [a for a in locs if a != str(buf)]
        if others: return "TEXT-AGREE/BUF-MISMATCH@" + ",".join(others)
        return "EMPTY" if not ep else "DISAGREE"
    if len(locs) == 1: return "TEXT-AGREE/B4-BUF@" + locs[0]     # emu dinh vi buffer DUY NHAT
    return "TEXT-AMBIGUOUS" if locs else "NOT-FOUND"

# ---------- emulate co huong ----------
def load_memory(emu, program):
    import jpype
    JByteArr = jpype.JArray(jpype.JByte)
    st, n = emu.getSharedState(), 0
    for b in program.getMemory().getBlocks():
        if not b.isInitialized() or not b.isLoaded(): continue
        size = int(b.getSize())
        arr = JByteArr(size); b.getBytes(b.getStart(), arr)
        st.setVar(b.getStart(), size, True, arr); n += size
    return n

def reach_set(program, func, target):
    """Tap block (entry offset) TU DO di toi duoc block chua target (BFS nguoc tren CFG noi bo)."""
    from ghidra.program.model.block import BasicBlockModel
    from ghidra.util.task import TaskMonitor
    M = TaskMonitor.DUMMY; bbm = BasicBlockModel(program); body = func.getBody()
    preds = collections.defaultdict(set); blocks = {}
    it = bbm.getCodeBlocksContaining(body, M)
    while it.hasNext():
        bl = it.next(); blocks[bl.getFirstStartAddress().getOffset()] = bl
        di = bl.getDestinations(M)
        while di.hasNext():
            d = di.next().getDestinationAddress()
            if body.contains(d): preds[d.getOffset()].add(bl.getFirstStartAddress().getOffset())
    tb = bbm.getFirstCodeBlockContaining(target, M)
    if tb is None: return set(), bbm
    seen, todo = set(), [tb.getFirstStartAddress().getOffset()]
    while todo:
        x = todo.pop()
        if x in seen: continue
        seen.add(x); todo.extend(preds[x])
    return seen, bbm

def emulate_rec(program, func, rec, lib, use_userop=True):
    """Tra dict: status, plain (bytes doc tu buffer), steps, forced (so nhanh bi lai)."""
    return emulate_to(program, func, rec.get("ldr"), rec["buf"], lib, use_userop, False)

def emulate_to(program, func, target, buf, lib, use_userop=True, stop_at_target=False):
    """stop_at_target=False: target la waypoint, qua no roi chay tu nhien toi call ke tiep.
       stop_at_target=True : dung NGAY khi PC == target (sweep: target = moi lenh call)."""
    from ghidra.pcode.emu import PcodeEmulator
    from ghidra.program.model.pcode import PcodeOp
    from ghidra.util.task import TaskMonitor
    M = TaskMonitor.DUMMY
    listing = program.getListing(); body = func.getBody()
    af = program.getAddressFactory().getDefaultAddressSpace()
    # buf co the None (Phase-3 dung o ranh gioi stub) -> emu tu dinh vi qua quet .bss
    # Diem moc (waypoint) RIENG cua chuoi: lenh ldr nap blob cipher cua chunk dau (hybrid: lenh stur
    # tail). Ly do (v1 -> v2, xem w10b4_emu_v1.log): dich = callsite lam 4 chuoi buffer-chung cua
    # log_event cung di 1 path -> chi 1 chuoi duoc giai; callsite "lenh call ke tiep theo dia chi"
    # khong phai consumer that khi code dung chung (bad prefix). Sau moc: chay TU NHIEN (khong lai
    # nhanh) toi lenh call/ret dau tien -> stub (ke ca chunk tail) da chay xong.
    tkind = "call-target" if stop_at_target else "waypoint-ldr"
    if target is None: return {"status": "no-target"}
    canreach, bbm = reach_set(program, func, target)

    emu = PcodeEmulator(program.getLanguage()); load_memory(emu, program)
    th = emu.newThread(); ar = th.getArithmetic(); st = th.getState()
    lang = program.getLanguage()
    import jpype
    def setreg(name, v): st.setVar(lang.getRegister(name), ar.fromConst(jpype.JLong(v), jpype.JInt(lang.getRegister(name).getNumBytes())))
    setreg("sp", STACK_TOP); setreg("x30", RET_SENTINEL)
    th.overrideContextWithDefault(); th.setCounter(func.getEntryPoint())
    composed = th.getUseropLibrary().compose(lib) if use_userop else th.getUseropLibrary()

    def step_one():
        th.stepPcodeOp()                                   # decode + mo frame
        while True:
            fr = th.getFrame()
            if fr is None: return
            if fr.isFinished(): th.stepPcodeOp(); return   # finishInstruction -> cap nhat PC
            op = fr.getCode().get(fr.index())
            if op.getOpcode() == PcodeOp.CALLOTHER and use_userop:
                th.getExecutor().step(fr, composed)          # executor dispatch -> NeonLib
            else:
                th.stepPcodeOp()

    from ghidra.pcode.exec import PcodeExecutorStatePiece
    RSN = PcodeExecutorStatePiece.Reason.INSPECT; stop_call, stop_args = None, None
    steps = forced = 0; status = "budget"; passed = False; seen_br = collections.Counter(); LOOP_K = 64
    try:
        while steps < MAX_STEPS:
            pc = th.getCounter()
            if pc.getOffset() == RET_SENTINEL:
                status = "ret-after-waypoint" if passed else "ret-before-waypoint"; break
            if not body.contains(pc): status = "left-function@%s" % pc; break
            ins = listing.getInstructionAt(pc)
            if ins is None: status = "no-instr@%s" % pc; break
            ft = ins.getFlowType()
            if stop_at_target and pc == target: status = "reached"; break
            if ft.isCall() and passed:                     # stub xong truoc consumer call
                status = "reached"; stop_call = pc
                stop_args = [int.from_bytes(bytes((x & 0xff) for x in st.getVar(lang.getRegister("x%d" % k),
                             RSN)), "little") for k in range(4)]   # x0..x3 = tham so call (AAPCS64)
                break
            if ft.isCall():                                # bo qua call ngoai: x0=0, PC=fallthrough
                th.dropInstruction() if th.getFrame() is not None else None
                setreg("x0", 0); th.overrideCounter(ins.getFallThrough()); steps += 1; continue
            step_one(); steps += 1
            if pc == target: passed = True
            if ft.isConditional() and ft.isJump() and not passed:
                new = th.getCounter()
                succ = [ins.getFallThrough()] + [r.getToAddress() for r in ins.getReferencesFrom()
                                                if r.getReferenceType().isJump()]
                nb = bbm.getFirstCodeBlockContaining(new, M)
                seen_br[pc.getOffset()] += 1
                # pha vong lap: nhanh nay chay > LOOP_K lan (input tuong trung = 0 khong thoat) -> thu nhanh kia
                looping = seen_br[pc.getOffset()] > LOOP_K
                if looping or nb is None or nb.getFirstStartAddress().getOffset() not in canreach:
                    for s in succ:
                        if s is None or s == new: continue
                        sb = bbm.getFirstCodeBlockContaining(s, M)
                        if sb is not None and sb.getFirstStartAddress().getOffset() in canreach:
                            th.overrideCounter(s); forced += 1; break
    except Exception as e:
        status = "EXC@%s: %s" % (th.getCounter(), str(e).splitlines()[0][:160])
    written = scan_bss(program, st)
    raw = bytes((x & 0xff) for x in st.inspectConcrete(buf, MAX_STR)) if buf is not None else b""
    nul = raw.find(0)
    return {"status": status, "plain": raw[:nul] if nul >= 0 else raw, "steps": steps,
            "forced": forced, "target": "%s(%s)" % (target, tkind), "bss_written": written,
            "stop_call": stop_call, "stop_args": stop_args}

def scan_bss(program, st):
    # quet TOAN BO .bss sau emulate: moi chuoi printable (>=2B, ket thuc NUL) da duoc ghi
    bss = program.getMemory().getBlock(".bss")
    blen = int(bss.getSize()) if bss is not None else 0    # ban clean co the khong co .bss
    braw = b"" if bss is None else None
    if bss is not None: braw = bytes((x & 0xff) for x in st.inspectConcrete(bss.getStart(), blen))
    written, i = [], 0
    while i < blen:
        j = i
        while j < blen and 32 <= braw[j] < 127 or (j < blen and braw[j] in (9, 10, 13) and j > i): j += 1
        if j - i >= 2 and (j == blen or braw[j] == 0):
            written.append((bss.getStart().add(i).toString(), braw[i:j].decode("latin-1"))); i = j
        else: i = max(j, i + 1)
    return written

def step_instruction(th, composed):
    """1 lenh, CALLOTHER (NEON_ushl) di qua thu vien `composed` (thread mac dinh khong co userop nay)."""
    from ghidra.program.model.pcode import PcodeOp
    th.stepPcodeOp()
    while True:
        fr = th.getFrame()
        if fr is None: return
        if fr.isFinished(): th.stepPcodeOp(); return
        op = fr.getCode().get(fr.index())
        if op.getOpcode() == PcodeOp.CALLOTHER: th.getExecutor().step(fr, composed)
        else: th.stepPcodeOp()

def emulate_case(program, func, start, inv_bytes, lib, max_steps=MAX_STEPS):
    """emu VAO THANG 1 case CFF: nap trang thai bat bien tai dispatcher (inv_bytes: {(space, off): byte}
    tu deob_cff, gom S=state cua case, hang so trong thanh ghi, sp), dat PC = dau case roi chay TU NHIEN
    (S cu the -> dispatcher tu dan sang case ke tiep; call ngoai bo qua, x0=0) toi ret/budget.
    Ly do: duoi CFF re nhanh that thanh csel tren gia tri chuong trinh, emu tu entry (emulate_to) khong lai
    duoc toi case can chuoi; vao thang moi case thi moi stub giai chuoi deu duoc chay it nhat 1 lan."""
    from ghidra.pcode.emu import PcodeEmulator
    import jpype
    lang = program.getLanguage(); listing = program.getListing(); body = func.getBody()
    emu = PcodeEmulator(lang); load_memory(emu, program)
    th = emu.newThread(); ar = th.getArithmetic(); st = th.getState()
    JB = jpype.JArray(jpype.JByte)
    spaces = {"register": lang.getAddressFactory().getRegisterSpace(),
              "ram": program.getAddressFactory().getDefaultAddressSpace()}
    for (sp, off), b in inv_bytes.items():
        if sp in spaces: st.setVar(spaces[sp].getAddress(off), 1, True, JB([b - 256 if b > 127 else b]))
    r30 = lang.getRegister("x30")
    st.setVar(r30, ar.fromConst(jpype.JLong(RET_SENTINEL), jpype.JInt(8)))
    th.overrideContextWithDefault(); th.setCounter(start)
    composed = th.getUseropLibrary().compose(lib)
    from ghidra.program.model.pcode import PcodeOp
    from ghidra.pcode.exec import PcodeExecutorStatePiece
    RSN = PcodeExecutorStatePiece.Reason.INSPECT
    steps, status, calls = 0, "budget", []
    try:
        while steps < max_steps:
            pc = th.getCounter()
            if pc.getOffset() == RET_SENTINEL: status = "ret"; break
            if not body.contains(pc): status = "left-function"; break
            ins = listing.getInstructionAt(pc)
            if ins is None: status = "no-instr"; break
            if ins.getFlowType().isCall():
                calls.append((pc.getOffset(), [int.from_bytes(bytes((x & 0xff) for x in st.getVar(lang.getRegister("x%d" % k), RSN)),
                              "little") for k in range(4)]))                     # doi so x0..x3 tai moi call (AAPCS64)
                if ins.getFallThrough() is None: status = "tailcall"; break      # `b printf` = thoat ham
                st.setVar(lang.getRegister("x0"), ar.fromConst(jpype.JLong(0), jpype.JInt(8)))
                th.overrideCounter(ins.getFallThrough()); steps += 1; continue
            step_instruction(th, composed); steps += 1
    except Exception as e:
        status = "EXC: %s" % str(e).splitlines()[0][:120]
    return {"status": status, "steps": steps, "bss_written": scan_bss(program, st), "calls": calls}

def sweep(program, func, gt):
    """Emu DOC LAP voi static: waypoint = DAU MOI basic block cua ham (v6 dung dich = lenh call chi
       phu 7/16 -- it call, nhieu path; xem w10b4_emu_v6.log); qua block roi chay tu nhien toi call.
       Hop moi chuoi .bss da ghi.
       Do 'emu-only recall' tren toan bo GT (ke ca chuoi scalar ma static khong nham toi)."""
    found, runs = {}, []
    from ghidra.program.model.block import BasicBlockModel
    from ghidra.util.task import TaskMonitor
    it = BasicBlockModel(program).getCodeBlocksContaining(func.getBody(), TaskMonitor.DUMMY)
    calls = []
    while it.hasNext(): calls.append(it.next().getFirstStartAddress())
    for ca in calls:
        stats = {"ushl_calls": 0}
        e = emulate_to(program, func, ca, None, make_neon_library(stats), True, False)
        runs.append((str(ca), e["status"], e["steps"], e["forced"]))
        for a, t in e["bss_written"]: found.setdefault(t, a)
    hit = [g for g in gt if g in found]
    fp = [t for t in found if t not in gt]
    return found, hit, fp, runs

def main():
    t0 = time.time()
    print("=" * 84); print("[w10 B4] PcodeEmulator + NEON userop (compose) --- kiem chung cheo static vs emu")
    print("run_utc=%s" % time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())); print("=" * 84)
    rows = []
    global MAN, SWEEP
    MAN = json.load(open("manifest.json")); SWEEP = []
    import pyghidra
    pyghidra.start()
    for so, entry in SAMPLES:
        with D.open_so(so) as flat:
            program = flat.getCurrentProgram(); func = D.find_entry(program, entry)
            res = D.analyze_strings(flat, program, func)
            gt = next(fn["ground_truth"]["strings"] for fn in MAN["functions"] if fn["entry_symbol"] == entry)
            found, hit, fp, runs = sweep(program, func, gt)
            SWEEP.append((entry, len(gt), len(hit), fp, [g for g in gt if g not in hit]))
            print("\n--- SWEEP %s: %d block-waypoint, emu-only tim duoc %d/%d GT; FP=%s; miss=%s"
                  % (entry, len(runs), len(hit), len(gt), fp, [g for g in gt if g not in hit]))
            for r in runs: print("      run target=%s status=%s steps=%s forced=%s" % r)
            for t, a in found.items(): print('      %s "%s"' % (a, D.esc(t)))
            print("\n--- %s (%s): static recovered=%d" % (entry, so, len(res["recovered"])))
            for rec in res["recovered"]:
                stats = {"ushl_calls": 0}
                lib = make_neon_library(stats)
                ts = time.time(); e = emulate_rec(program, func, rec, lib, True); dt = time.time() - ts
                ctl = emulate_rec(program, func, rec, None, False)
                sp = rec["plain"]
                ep = e.get("plain", b"").decode("latin-1")
                verdict = classify(sp, ep, rec["buf"], e.get("bss_written", []))
                row = {"func": entry, "buf": str(rec["buf"]), "static": sp, "emu": ep,
                       "verdict": verdict, "emu_status": e.get("status"), "steps": e.get("steps"),
                       "forced": e.get("forced"), "ushl_calls": stats["ushl_calls"],
                       "target": e.get("target"), "ctl_status": ctl.get("status"),
                       "ctl_plain": ctl.get("plain", b"").decode("latin-1"), "t_emu_s": round(dt, 3)}
                rows.append(row)
                print('  [%s] buf=%s static="%s" emu="%s"' % (verdict, row["buf"], D.esc(sp), D.esc(ep)))
                print('         emu: status=%s steps=%s forced=%s ushl_calls=%d target=%s t=%.3fs'
                      % (row["emu_status"], row["steps"], row["forced"], row["ushl_calls"], row["target"], dt))
                print('         control(no userop): status=%s plain="%s"' % (row["ctl_status"], D.esc(row["ctl_plain"])))
                print('         .bss written: %s' % ", ".join('%s="%s"' % (a, D.esc(t)) for a, t in e.get("bss_written", [])))
                if stats.get("first_op") and rows and len(rows) == 1: print("         first NEON_ushl op: %s" % stats["first_op"])
    # doi chung am: sweep tren 6 ban _clean (chuoi o .rodata, .bss khong bi ghi chuoi) -> ky vong 0
    clean_fp = 0
    for fn in MAN["functions"]:
        for v in fn["variants"]:
            if v["techniques"]: continue
            with D.open_so(v["so"]) as flat:
                program = flat.getCurrentProgram(); func = D.find_entry(program, fn["entry_symbol"])
                found, hit, fp, runs = sweep(program, func, [])
                clean_fp += len(found)
                print("  [clean control] %-28s blocks=%d  .bss strings=%d %s"
                      % (v["id"], len(runs), len(found), list(found)[:3]))
    n = len(rows); c = collections.Counter(r["verdict"] for r in rows)
    ctl_dead = sum(1 for r in rows if "NEON_ushl" in (r["ctl_status"] or ""))
    ctl_ok = sum(1 for r in rows if r["ctl_plain"] == r["static"] and r["static"])
    print("\n" + "=" * 84); print("[METRICS B4]  n = %d chuoi static recovered (mau so)" % n)
    c = collections.Counter(r["verdict"].split("@")[0] for r in rows)
    for k in ("AGREE", "EMU-EXTENDS", "TEXT-AGREE/B4-BUF", "TEXT-AGREE/BUF-MISMATCH",
              "TEXT-AMBIGUOUS", "DISAGREE", "EMPTY", "NOT-FOUND"):
        print("   %-24s = %d/%d" % (k, c.get(k, 0), n))
    txt = c["AGREE"] + c["TEXT-AGREE/B4-BUF"] + c["TEXT-AGREE/BUF-MISMATCH"]
    print("   => emu xac nhan TEXT static (khop byte-exact)   = %d/%d" % (txt, n))
    print("   => emu bo sung TEXT day du hon static (EXTENDS)  = %d/%d" % (c["EMU-EXTENDS"], n))
    print("   => buffer static duoc emu xac nhan              = %d/%d co buf" % (c["AGREE"] + c["EMU-EXTENDS"], sum(1 for r in rows if r["buf"] != "None")))
    print("   => buffer static bi emu bac bo (MISMATCH)       = %d" % c["TEXT-AGREE/BUF-MISMATCH"])
    print("   => buffer None duoc emu dinh vi duy nhat (B4)   = %d/%d None" % (c["TEXT-AGREE/B4-BUF"], sum(1 for r in rows if r["buf"] == "None")))
    print("   => DISAGREE (2 co che mau thuan)                = %d" % c["DISAGREE"])
    print("   control (KHONG userop): chet o NEON_ushl = %d/%d ; ra dung chuoi = %d/%d" % (ctl_dead, n, ctl_ok, n))
    print("   tong NEON_ushl da emulate = %d ; runtime tong = %.2fs" % (sum(r["ushl_calls"] for r in rows), time.time() - t0))
    tg = sum(x[1] for x in SWEEP); th_ = sum(x[2] for x in SWEEP); tfp = sum(len(x[3]) for x in SWEEP)
    print("   SWEEP emu-only (doc lap static, n = %d chuoi GT ca NEON + scalar): recall = %d/%d ; FP = %d"
          % (tg, th_, tg, tfp))
    print("   SWEEP tren 6 ban _clean (doi chung am): so chuoi .bss bi ghi = %d (ky vong 0)" % clean_fp)
    print("=" * 84)
    with open(os.path.join(HERE, "..", "results", "logs", "w10b4_emu_rows.json"), "w") as f: json.dump(rows, f, indent=1, ensure_ascii=False)

if __name__ == "__main__": main()
