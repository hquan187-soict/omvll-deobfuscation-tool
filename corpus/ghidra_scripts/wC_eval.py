#!/usr/bin/env python3
# wC_eval.py --- Tuan C: danh gia deob_cff.
#  (1) Khoi phuc: so case, state, canh; CC_clean (binary sach) / CC_fla (Ghidra tho) / CC_recovered / CC_source.
#  (2) Kiem chung DONG (oracle doc lap): chay ham _fla THAT tren PcodeEmulator voi input cu the (seed co
#      dinh), ghi chuoi bien trang thai tai dispatcher + case thuc su nhay toi. Do:
#        state_cov  = state quan sat duoc co trong map khoi phuc va map DUNG case  / state quan sat
#        edge_cov   = canh (s_i -> s_i+1) quan sat duoc co trong do thi khoi phuc  / canh quan sat
#        equiv      = gia tri tra ve ban _fla == ban _clean tren cung input       / so input
#  (3) Doi chung am: quet MOI ham (>=10 lenh) cua 13 .so khong co CFF -> so dispatcher bao nham (ky vong 0).
import sys, os, time, json, random, collections
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import deob_strings as D, deob_cff as C, cc_eval as CC, w10_emu_neon as E

SEED, N_INPUTS, MAX_STEPS = 2026, 40, 20000
HEAP = 0x60000000

def gen_inputs(fn, rnd):
    out = []
    for _ in range(N_INPUTS):
        if fn == "vending_fsm":
            ev = [rnd.choice([0, 1, 1, 2, 3]) for _ in range(rnd.randint(0, 10))]
            out.append(("ints", ev))
        elif fn == "classify_number":
            out.append(("int", rnd.choice([0, 1, -1, 2, 100, 101, -101, -100, 7, -8, 1000, -1000,
                                            rnd.randint(-500, 500)])))
        elif fn == "sum_digits_checksum":
            out.append(("bytes", bytes(rnd.randrange(256) for _ in range(rnd.randint(0, 12)))))
        elif fn == "validate_license":
            body = rnd.choice(["HUST2026", "HUST2025", "XXXX"]) + "".join(rnd.choice("0123456789AB") for _ in range(rnd.randint(0, 8)))
            out.append(("str", rnd.choice(["LIC-", "LIC-", "LIK-"]) + body))
    return out

def _cstr(rd, a, lim=256):
    b = bytearray()
    while len(b) < lim:
        c = rd(a + len(b), 1)[0]
        if c == 0: break
        b.append(c)
    return bytes(b)

def emulate_call(program, func, inp, head=None, in_D=None):
    """Chay ham voi 1 input. Tra (x0 ket qua 32-bit co dau, trace[(state, case_pc)], status)."""
    import jpype
    from ghidra.pcode.emu import PcodeEmulator
    lang = program.getLanguage(); listing = program.getListing(); fm = program.getFunctionManager()
    emu = PcodeEmulator(lang); E.load_memory(emu, program)
    th = emu.newThread(); ar = th.getArithmetic(); st = th.getState()
    af = program.getAddressFactory().getDefaultAddressSpace()
    JB = jpype.JArray(jpype.JByte)
    def setreg(n, v): st.setVar(lang.getRegister(n), ar.fromConst(jpype.JLong(v), jpype.JInt(lang.getRegister(n).getNumBytes())))
    def getreg(n, k=8): return int.from_bytes(bytes((x & 0xff) for x in st.getVar(lang.getRegister(n), RSN)), "little") & ((1 << (8 * k)) - 1)
    def wmem(a, b): st.setVar(af.getAddress(a), len(b), True, JB([x - 256 if x > 127 else x for x in b]))
    def rmem(a, n): return bytes((x & 0xff) for x in st.inspectConcrete(af.getAddress(a), n))
    from ghidra.pcode.exec import PcodeExecutorStatePiece
    RSN = PcodeExecutorStatePiece.Reason.INSPECT
    setreg("sp", E.STACK_TOP); setreg("x30", E.RET_SENTINEL)
    kind, v = inp
    if kind == "int": setreg("x0", v & 0xffffffffffffffff)
    elif kind == "ints":
        wmem(HEAP, b"".join((x & 0xffffffff).to_bytes(4, "little") for x in v) + b"\0" * 4); setreg("x0", HEAP); setreg("x1", len(v))
    elif kind == "bytes": wmem(HEAP, v + b"\0"); setreg("x0", HEAP); setreg("x1", len(v))
    elif kind == "str": wmem(HEAP, v.encode() + b"\0"); setreg("x0", HEAP)
    th.overrideContextWithDefault(); th.setCounter(func.getEntryPoint())
    trace, steps, status, pending = [], 0, "budget", None
    while steps < MAX_STEPS:
        pc = th.getCounter()
        if pc.getOffset() == E.RET_SENTINEL: status = "ret"; break
        o = pc.getOffset()
        if pending is not None and in_D is not None and o not in in_D:
            trace.append((pending, o)); pending = None
        if head is not None and o == head: pending = getreg("w8", 4) if False else getreg(HEADREG[0], 4)
        ins = listing.getInstructionAt(pc)
        if ins is None: status = "no-instr@%s" % pc; break
        if ins.getFlowType().isCall():                    # stub libc toi thieu (chi cho validate_license)
            tgt = [r.getToAddress() for r in ins.getReferencesFrom() if r.getReferenceType().isCall()]
            f = fm.getFunctionAt(tgt[0]) if tgt else None
            nm = f.getName() if f else "?"
            if f is not None and f.isThunk(): nm = f.getThunkedFunction(True).getName()
            x0, x1, x2 = getreg("x0"), getreg("x1"), getreg("x2")
            if nm == "strncmp":
                a, b = _cstr(rmem, x0)[:x2], _cstr(rmem, x1)[:x2]; r = (a > b) - (a < b)
            elif nm == "strlen": r = len(_cstr(rmem, x0))
            elif nm == "strstr":
                h, nd = _cstr(rmem, x0), _cstr(rmem, x1); i = h.find(nd); r = 0 if i < 0 else x0 + i
            elif nm in ("printf", "puts"): r = 0
            else: status = "unknown-call:%s" % nm; break
            setreg("x0", r & 0xffffffffffffffff); th.overrideCounter(ins.getFallThrough()); steps += 1; continue
        th.stepInstruction(); steps += 1
    r = getreg("x0", 4); r = r - (1 << 32) if r >> 31 else r
    return r, trace, status

HEADREG = ["w8"]

def main():
    t0 = time.time(); man = json.load(open("manifest.json"))
    print("=" * 96); print("[wC_eval] CFF deob --- run_utc=%s seed=%d inputs/ham=%d" % (
        time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), SEED, N_INPUTS)); print("=" * 96)
    src_dp = {fn["entry_symbol"]: fn["ground_truth"]["control_flow"]["source_decision_points"] for fn in man["functions"]}
    rows = []
    for fn in ("vending_fsm", "classify_number", "sum_digits_checksum", "validate_license"):
        rnd = random.Random(SEED); inputs = gen_inputs(fn, rnd)
        with D.open_so("build/lib%s_clean.so" % fn) as flat:
            p = flat.getCurrentProgram(); f = D.find_entry(p, fn); ccc = CC.count_cfg(p, f)
            clean_ret = [emulate_call(p, f, i)[0] for i in inputs]
        with D.open_so("build/lib%s_fla.so" % fn) as flat:
            p = flat.getCurrentProgram(); f = D.find_entry(p, fn); ccf = CC.count_cfg(p, f)
            ts = time.perf_counter(); res = C.analyze(flat, p, f); dt = time.perf_counter() - ts
            print("\n### %s_fla" % fn)
            if res is None or "error" in res:
                print("    deob_cff: KHONG khoi phuc (%s)" % (res and res.get("error"))); rows.append({"fn": fn, "ok": False}); continue
            print("    " + C.describe(res).replace("\n", "\n    "))
            ccr = C.recovered_cc(res); HEADREG[0] = res["sreg"]
            in_D = set(i.getAddress().getOffset() for b in res["dispatcher"]["region"]
                       for i in C._instrs(p, res["dispatcher"]["blocks"][b]))
            obs_s, obs_e, ok_s, ok_e, eq, stat = set(), set(), set(), set(), 0, collections.Counter()
            for k, inp in enumerate(inputs):
                r, tr, status = emulate_call(p, f, inp, res["head"], in_D); stat[status] += 1
                eq += int(r == clean_ret[k] and status == "ret")
                for j, (s, cpc) in enumerate(tr):
                    obs_s.add((s, cpc))
                    if j + 1 < len(tr): obs_e.add((s, tr[j + 1][0]))
            ok_s = {x for x in obs_s if res["states"].get(x[0]) == x[1]}
            rec_edges = {(s, n) for s, c in res["states"].items() for n in res["edges"].get(c, [])}
            ok_e = obs_e & rec_edges
            n_ann = C.annotate(flat, p, f, res)
            row = {"fn": fn, "ok": True, "cases": len(res["cases"]), "states": len(res["states"]),
                   "edges": len(rec_edges), "default_states": len(res["default_states"]), "unmapped": len(res["unmapped"]),
                   "unresolved_paths": sum(v["unresolved"] for v in res["case_info"].values()),
                   "cc_clean": ccc["cc"], "cc_fla": ccf["cc"], "cc_rec": ccr["cc"], "cc_src": src_dp[fn] + 1,
                   "obs_states": len(obs_s), "ok_states": len(ok_s), "obs_edges": len(obs_e), "ok_edges": len(ok_e),
                   "edge_unobserved": len(rec_edges - obs_e), "equiv": eq, "n_in": len(inputs), "emu_status": dict(stat),
                   "meet_iters": res["meet_iters"], "fake_default": bool(res["default_blocks"]), "t_s": round(dt, 3), "annotated": n_ann}
            rows.append(row)
            print("    CC: clean=%d fla(Ghidra)=%d recovered=%d source(dp+1)=%d" % (row["cc_clean"], row["cc_fla"], row["cc_rec"], row["cc_src"]))
            print("    dong: state %d/%d dung case ; canh %d/%d nam trong do thi ; canh khoi phuc chua quan sat = %d"
                  % (len(ok_s), len(obs_s), len(ok_e), len(obs_e), row["edge_unobserved"]))
            print("    tuong duong fla==clean: %d/%d  emu status=%s  t=%.3fs meet_iters=%d" % (eq, len(inputs), dict(stat), dt, res["meet_iters"]))
            bad = sorted(obs_e - rec_edges)[:5]
            if bad: print("    CANH THIEU:", ["0x%08x->0x%08x" % b for b in bad])
    # (3) doi chung am
    print("\n[doi chung am] quet moi ham >=10 lenh trong cac .so KHONG co CFF:")
    files = [v["so"] for fn in man["functions"] for v in fn["variants"]] + ["build/libvalidate_license_combo.so",
             "build/libhardneg_O2.so"]                      # hard negative: VM bytecode + FSM viet tay hang 32-bit
    fp_total, nfunc_total, fp_sig = 0, 0, 0
    for so in files:
        with D.open_so(so) as flat:
            p = flat.getCurrentProgram(); nf = fp = 0
            for f in p.getFunctionManager().getFunctions(True):
                if f.isThunk() or f.isExternal(): continue
                if len(list(p.getListing().getInstructions(f.getBody(), True))) < 10: continue
                nf += 1
                r = C.analyze(flat, p, f)
                if r is not None and "error" not in r and r["cases"]:
                    fp += 1; sig = bool(r["default_blocks"]); fp_sig += int(sig)
                    print("    [dispatcher cau truc] %s %s cases=%d  co DefaultCase-gia O-MVLL=%s"
                          % (os.path.basename(so), f.getName(), len(r["cases"]), sig))
            fp_total += fp; nfunc_total += nf
            print("    %-42s ham=%d dispatcher=%d" % (os.path.basename(so), nf, fp))
    # dong thoi: tren ban _fla, chi dung 1 dispatcher / ham dich (khong bao them ham khac)
    print("\n" + "=" * 96); print("[BANG CFF]  n = 4 ham _fla")
    print("  %-20s %5s %6s %5s %8s %8s %6s %6s %10s %10s %7s" % ("ham", "case", "state", "canh", "CCclean", "CCfla", "CCrec", "CCsrc",
          "state_dyn", "edge_dyn", "equiv"))
    for r in rows:
        if not r["ok"]: print("  %-20s KHONG KHOI PHUC" % r["fn"]); continue
        print("  %-20s %5d %6d %5d %8d %8d %6d %6d %10s %10s %7s" % (r["fn"], r["cases"], r["states"], r["edges"], r["cc_clean"],
              r["cc_fla"], r["cc_rec"], r["cc_src"], "%d/%d" % (r["ok_states"], r["obs_states"]),
              "%d/%d" % (r["ok_edges"], r["obs_edges"]), "%d/%d" % (r["equiv"], r["n_in"])))
    ok = [r for r in rows if r["ok"]]
    print("  khoi phuc dispatcher: %d/4 ; state dong dung: %d/%d ; canh dong co trong do thi: %d/%d ; unresolved paths: %d"
          % (len(ok), sum(r["ok_states"] for r in ok), sum(r["obs_states"] for r in ok), sum(r["ok_edges"] for r in ok),
             sum(r["obs_edges"] for r in ok), sum(r["unresolved_paths"] for r in ok)))
    print("  doi chung am: %d dispatcher CAU TRUC / %d ham trong %d .so khong CFF ; trong do co chu ky DefaultCase-gia"
          " O-MVLL = %d (=> bao nham 'CFF O-MVLL')" % (fp_total, nfunc_total, len(files), fp_sig))
    print("  chu ky DefaultCase-gia tren 4 _fla: %d/4" % sum(1 for r in ok if r.get("fake_default")))
    print("  runtime tong = %.1fs" % (time.time() - t0)); print("=" * 96)
    json.dump(rows, open("wC_eval_rows.json", "w"), indent=1)

if __name__ == "__main__": main()
