#!/usr/bin/env python3
# deob_cff.py --- Tuan C --- O-MVLL ControlFlowFlattening: khoi phuc may trang thai (annotate, KHONG patch).
#
# Co che (wC_dissect_*.log, SPEC-CFF.md): than ham -> vong lap `dispatcher` so sanh bien trang thai S
# (thanh ghi w8, ban sao tren stack) voi cac hang 32-bit qua CAY TIM KIEM NHI PHAN (cmp/b.le/b.eq);
# moi khoi goc thanh 1 `case`; cuoi case gan S moi = (raw ^ K1) + K2 (ma hoa tuyen tinh co dinh),
# re nhanh that bien thanh csel chon raw; nhay ve dispatcher. Nhanh default = `ldr x1,<pc-8>; blr x1`
# (byte rac, chong IDA).
#
# Phuong phap: const-prop BIEN TRANG THAI bang mot bo thuc thi p-code nho tren mien {hang so, TOP}:
#   - gia tri chuong trinh (tham so, bo nho chua ghi) = TOP; hang so tu mov/movk/eor/add -> gap duoc;
#   - CBRANCH co dieu kien TOP (re nhanh that, ke ca csel ben trong lenh) -> TACH 2 path;
#   - call ngoai -> x0..x18 = TOP roi di tiep.
#   1) find_dispatcher: khoi co nhieu canh vao nhat, mo dau `cmp wS,...`; vung D = cac khoi chi gom
#      cmp/b.cond/b/mov-imm/movk lien thong tu do.
#   2) state0 = S tai dispatcher sau khi chay khoi entry.
#   3) map_state(s): chay D voi S=s (moi thu la hang) -> dia chi case dau tien ra khoi D.
#   4) case_succ(case): chay tu case toi khi quay ve dispatcher -> tap S ke tiep (moi path 1 gia tri).
#   5) worklist tu state0 toi diem bat dong -> do thi case->case (+ EXIT khi ret).
# KHONG doan: path ra TOP / khong ve dispatcher -> ghi "unresolved", khong them canh.
import sys, os, collections
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)

SP0, MAX_INS, MAX_PATHS = 0x7fff0000, 600, 64
DISP_MNEM = {"cmp", "mov", "movk", "b"}           # + moi b.<cond>

# ------------------------------------------------------------------ bo thuc thi p-code {const, TOP}
class St:
    """Bo nho theo BYTE: key (space, offset) -> 0..255; thieu = TOP. Dung chung cho register/unique/ram."""
    __slots__ = ("m",)
    def __init__(self, m=None): self.m = dict(m) if m else {}
    def copy(self): return St(self.m)

def _rd(st, vn, program):
    sp = vn.getAddress().getAddressSpace(); off = vn.getOffset(); n = vn.getSize()
    if vn.isConstant(): return off & ((1 << (8 * n)) - 1)
    name = sp.getName(); v = 0
    for i in range(n):
        b = st.m.get((name, off + i))
        if b is None and name == "ram":            # doc thang tu file neu chua ghi (rodata/literal)
            try:
                a = sp.getAddress(off + i); mem = program.getMemory()
                if mem.getBlock(a) is not None and mem.getBlock(a).isInitialized() and \
                   not mem.getBlock(a).isWrite():
                    b = mem.getByte(a) & 0xff
            except Exception: b = None
        if b is None: return None
        v |= b << (8 * i)
    return v

def _wr(st, vn, val):
    name = vn.getAddress().getAddressSpace().getName(); off = vn.getOffset()
    for i in range(vn.getSize()):
        if val is None: st.m.pop((name, off + i), None)
        else: st.m[(name, off + i)] = (val >> (8 * i)) & 0xff

def _wr_mem(st, addr, n, val):
    for i in range(n):
        if val is None: st.m.pop(("ram", addr + i), None)
        else: st.m[("ram", addr + i)] = (val >> (8 * i)) & 0xff

def _sx(v, n):
    b = 8 * n; return v - (1 << b) if v >> (b - 1) & 1 else v

def _alu(opc, ins, out_n, program, st):
    from ghidra.program.model.pcode import PcodeOp as P
    vals = [_rd(st, v, program) for v in ins]
    if any(v is None for v in vals): return None
    n0 = ins[0].getSize(); M = (1 << (8 * out_n)) - 1; a = vals[0]; b = vals[1] if len(vals) > 1 else None
    if opc == P.COPY: return a & M
    if opc == P.INT_ADD: return (a + b) & M
    if opc == P.INT_SUB: return (a - b) & M
    if opc == P.INT_XOR: return (a ^ b) & M
    if opc == P.INT_AND: return (a & b) & M
    if opc == P.INT_OR: return (a | b) & M
    if opc == P.INT_MULT: return (a * b) & M
    if opc == P.INT_NEGATE: return (~a) & M
    if opc == P.INT_2COMP: return (-a) & M
    if opc == P.INT_LEFT: return (a << b) & M if b < 64 else 0
    if opc == P.INT_RIGHT: return (a >> b) & M
    if opc == P.INT_SRIGHT: return (_sx(a, n0) >> min(b, 63)) & M
    if opc == P.INT_ZEXT: return a & M
    if opc == P.INT_SEXT: return _sx(a, n0) & M
    if opc == P.SUBPIECE: return (a >> (8 * b)) & M
    if opc == P.PIECE: return ((a << (8 * ins[1].getSize())) | b) & M
    if opc == P.INT_EQUAL: return int(a == b)
    if opc == P.INT_NOTEQUAL: return int(a != b)
    if opc == P.INT_LESS: return int(a < b)
    if opc == P.INT_LESSEQUAL: return int(a <= b)
    if opc == P.INT_SLESS: return int(_sx(a, n0) < _sx(b, n0))
    if opc == P.INT_SLESSEQUAL: return int(_sx(a, n0) <= _sx(b, n0))
    if opc == P.INT_CARRY: return int(a + b > (1 << (8 * n0)) - 1)
    if opc == P.INT_SCARRY:
        r = _sx((a + b) & ((1 << (8 * n0)) - 1), n0); return int(r != _sx(a, n0) + _sx(b, n0))
    if opc == P.INT_SBORROW:
        r = _sx((a - b) & ((1 << (8 * n0)) - 1), n0); return int(r != _sx(a, n0) - _sx(b, n0))
    if opc == P.BOOL_NEGATE: return int(not a)
    if opc == P.BOOL_AND: return int(bool(a) and bool(b))
    if opc == P.BOOL_OR: return int(bool(a) or bool(b))
    if opc == P.BOOL_XOR: return int(bool(a) != bool(b))
    if opc == P.POPCOUNT: return bin(a).count("1")
    return None                                    # op la (chia, float, ...) -> TOP

CALL_CLOBBER = ["x%d" % i for i in range(19)]

def run_paths(program, start, st0, stop, func_body, max_ins=MAX_INS, max_paths=MAX_PATHS):
    """Thuc thi tu `start`. stop(addr)->True: dung TRUOC lenh do. Tra list (ly_do, addr, St).
    Ly do: 'stop' | 'ret' | 'tailcall' | 'noreturn' | 'leave' | 'indirect' | 'budget' | 'paths'."""
    from ghidra.program.model.pcode import PcodeOp as P
    listing = program.getListing(); lang = program.getLanguage()
    af = program.getAddressFactory().getDefaultAddressSpace()
    work = [(start.getOffset(), 0, st0.copy(), 0)]; done = []; forks = 0
    while work:
        pc, idx, st, n = work.pop()
        while True:
            a = af.getAddress(pc)
            if idx == 0:
                if stop(a): done.append(("stop", a, st)); break
                if not func_body.contains(a):        # ra khoi than ham: vao dau 1 ham khac = tail call (b printf)
                    done.append(("tailcall" if program.getFunctionManager().getFunctionAt(a) else "leave", a, st)); break
                if n >= max_ins: done.append(("budget", a, st)); break
            ins = listing.getInstructionAt(a)
            if ins is None: done.append(("leave", a, st)); break
            ops = ins.getPcode(); nxt = None; end = False
            if ins.getFlowType().isCall() and idx == 0:          # call ngoai: clobber, di tiep
                for r in CALL_CLOBBER: _wr(st, _regvn(lang, r), None)
                if ins.getFallThrough() is None:     # CALL_TERMINATOR: tail call `b printf` (hoac noreturn) = thoat ham
                    done.append(("tailcall", a, st)); break
                pc, idx, n = ins.getFallThrough().getOffset(), 0, n + 1; continue
            i = idx
            while i < len(ops):
                op = ops[i]; opc = op.getOpcode(); out = op.getOutput()
                if opc == P.BRANCH:
                    d = op.getInput(0)
                    if d.isConstant(): i += _sx(d.getOffset(), 4); continue
                    nxt = d.getOffset(); break
                if opc == P.CBRANCH:
                    c = _rd(st, op.getInput(1), program); d = op.getInput(0)
                    if c is None:                                 # re nhanh that -> tach path
                        forks += 1
                        if forks > max_paths: done.append(("paths", a, st)); end = True; break
                        st2 = st.copy(); _wr(st2, op.getInput(1), 1)
                        if d.isConstant(): work.append((pc, i + _sx(d.getOffset(), 4), st2, n))
                        else: work.append((d.getOffset(), 0, st2, n + 1))
                        _wr(st, op.getInput(1), 0); i += 1; continue
                    if c:
                        if d.isConstant(): i += _sx(d.getOffset(), 4); continue
                        nxt = d.getOffset(); break
                    i += 1; continue
                if opc == P.RETURN: done.append(("ret", a, st)); end = True; break
                if opc in (P.BRANCHIND, P.CALLIND, P.CALL): done.append(("indirect", a, st)); end = True; break
                if opc == P.LOAD:
                    ad = _rd(st, op.getInput(1), program)
                    if ad is None: _wr(st, out, None)
                    else:
                        v = _rd(st, _fake(program, ad, out.getSize()), program)
                        _wr(st, out, v)
                    i += 1; continue
                if opc == P.STORE:
                    ad = _rd(st, op.getInput(1), program)
                    if ad is not None: _wr_mem(st, ad, op.getInput(2).getSize(), _rd(st, op.getInput(2), program))
                    i += 1; continue
                if opc == P.CALLOTHER:
                    if out is not None: _wr(st, out, None)
                    i += 1; continue
                if out is not None: _wr(st, out, _alu(opc, [op.getInput(k) for k in range(op.getNumInputs())],
                                                      out.getSize(), program, st))
                i += 1
            if end: break
            pc = nxt if nxt is not None else ins.getFallThrough().getOffset()
            idx, n = 0, n + 1
    return done

def _regvn(lang, name):
    from ghidra.program.model.pcode import Varnode
    r = lang.getRegister(name); return Varnode(r.getAddress(), r.getMinimumByteSize())

def _fake(program, addr, n):
    from ghidra.program.model.pcode import Varnode
    return Varnode(program.getAddressFactory().getDefaultAddressSpace().getAddress(addr), n)

def reg_val(program, st, name, n=4):
    from ghidra.program.model.pcode import Varnode
    r = program.getLanguage().getRegister(name)
    return _rd(st, Varnode(r.getAddress(), n), program)

def set_reg(program, st, name, val, n=4):
    from ghidra.program.model.pcode import Varnode
    r = program.getLanguage().getRegister(name); _wr(st, Varnode(r.getAddress(), n), val)

# ------------------------------------------------------------------ nhan dien dispatcher
def cfg(program, func):
    from ghidra.program.model.block import BasicBlockModel
    from ghidra.util.task import TaskMonitor
    M = TaskMonitor.DUMMY; bbm = BasicBlockModel(program); body = func.getBody()
    blocks, succ, pred = {}, collections.defaultdict(set), collections.defaultdict(set)
    it = bbm.getCodeBlocksContaining(body, M)
    while it.hasNext():
        b = it.next(); s = b.getFirstStartAddress().getOffset(); blocks[s] = b
        di = b.getDestinations(M)
        while di.hasNext():
            d = di.next().getDestinationAddress()
            if body.contains(d): succ[s].add(d.getOffset()); pred[d.getOffset()].add(s)
    return blocks, succ, pred

def _instrs(program, blk):
    return list(program.getListing().getInstructions(blk, True))

def _is_disp_block(program, blk, sreg):
    for ins in _instrs(program, blk):
        m = ins.getMnemonicString().lower()
        if m == "cmp":
            if str(ins.getOpObjects(0)[0]).lower() != sreg: return False
        elif m.startswith("b.") or m == "b": pass
        elif m in ("mov", "movk"):
            if ins.getNumOperands() < 2 or ins.getScalar(1) is None: return False
        else: return False
    return True

def find_dispatcher(program, func):
    """Tra dict {head, sreg, region} hoac None. Nguong: >=3 canh vao, vung D >=2 khoi."""
    blocks, succ, pred = cfg(program, func)
    cands = sorted(blocks, key=lambda s: -len(pred[s]))
    for h in cands[:3]:
        if len(pred[h]) < 3: break
        ins0 = _instrs(program, blocks[h])[0]
        if ins0.getMnemonicString().lower() != "cmp": continue
        sreg = str(ins0.getOpObjects(0)[0]).lower()
        region, todo = set(), [h]
        while todo:
            x = todo.pop()
            if x in region or not _is_disp_block(program, blocks[x], sreg): continue
            region.add(x); todo.extend(succ[x])
        if len(region) >= 2:
            return {"head": h, "heads": {h}, "extra_ins": set(), "sreg": sreg, "region": region,
                    "blocks": blocks, "succ": succ, "pred": pred}
    return _find_replicated(program, blocks, succ, pred)

def _find_replicated(program, blocks, succ, pred):
    """Tuan D: backend -O2 co the NHAN BAN (tail-duplicate) dispatcher: khong con 1 khoi head co >=3 canh vao,
    ma cap `cmp wS,X ; b.cond` dau cay nam o CUOI khoi entry va CUOI khoi cap nhat S (vd check_password _fla).
    sreg = thanh ghi duoc cmp o nhieu khoi-dispatch thuan nhat; vung D = cac khoi thuan + khoi chi co `b` vao D;
    heads = khoi D co canh vao tu ngoai + cap cmp/b.cond o duoi khoi ngoai D ma moi successor deu trong D."""
    def cmp_reg(b):            # khoi-dispatch thuan: [mov/movk hang]* cmp wS,X b.cond
        ins = _instrs(program, b)
        cm = [i for i in ins if i.getMnemonicString().lower() == "cmp"]
        if len(ins) < 2 or not cm or not ins[-1].getMnemonicString().lower().startswith("b."): return None
        r = str(cm[0].getOpObjects(0)[0]).lower()
        return r if _is_disp_block(program, b, r) else None
    cnt = collections.Counter(r for r in map(cmp_reg, blocks.values()) if r)
    if not cnt: return None
    sreg, k = cnt.most_common(1)[0]
    if k < 2: return None
    region = {s for s, b in blocks.items() if cmp_reg(b) == sreg}
    # khoi khong co cmp nhung chi chuan bi/nhay vao D: `b` don, hoac mov/movk hang vao thanh ghi TAM (khac sreg) roi
    # roi xuong khoi cmp (Ghidra cat khoi tai dich cua ldr-literal cua DefaultCase gia). Khoi gan sreg la case, khong lay.
    grow = True
    while grow:
        grow = False
        for s, b in blocks.items():
            if s in region or not succ[s] or not succ[s] <= region or not _is_disp_block(program, b, sreg): continue
            ins = _instrs(program, b)
            if any(i.getMnemonicString().lower() == "cmp" for i in ins): continue
            if any(i.getMnemonicString().lower() in ("mov", "movk") and str(i.getOpObjects(0)[0]).lower() == sreg for i in ins): continue
            region.add(s); grow = True
    heads, extra = {s for s in region if any(p not in region for p in pred[s])}, set()
    for s, b in blocks.items():
        if s in region: continue
        ins = _instrs(program, b)
        if len(ins) >= 2 and ins[-2].getMnemonicString().lower() == "cmp" and ins[-1].getMnemonicString().lower().startswith("b.") \
           and str(ins[-2].getOpObjects(0)[0]).lower() == sreg and succ[s] and succ[s] <= region:
            heads.add(ins[-2].getAddress().getOffset())
            extra |= {ins[-2].getAddress().getOffset(), ins[-1].getAddress().getOffset()}
    for s in [x for x in heads if x in region and _instrs(program, blocks[x])[0].getMnemonicString().lower().startswith("b.")]:
        # khoi D mo dau bang b.cond (Ghidra cat ngay sau cmp): co dieu kien tinh o khoi truoc -> head la lenh cmp do
        for pr in pred[s]:
            last = _instrs(program, blocks[pr])[-1]
            if pr not in region and last.getMnemonicString().lower() == "cmp" and str(last.getOpObjects(0)[0]).lower() == sreg:
                heads.add(last.getAddress().getOffset()); extra.add(last.getAddress().getOffset())
        heads.discard(s)
    if len(heads) < 2: return None
    return {"head": None, "heads": heads, "extra_ins": extra, "sreg": sreg, "region": region,
            "blocks": blocks, "succ": succ, "pred": pred}

def _is_default(program, blk):
    """DefaultCase cua O-MVLL: ldr x?,<literal> ; blr x? (byte rac phia sau)."""
    ins = _instrs(program, blk)
    return len(ins) >= 2 and ins[0].getMnemonicString().lower() == "ldr" and \
           ins[1].getMnemonicString().lower() == "blr"

# ------------------------------------------------------------------ khoi phuc may trang thai
def analyze(flat, program, func):
    d = find_dispatcher(program, func)
    if d is None: return None
    af = program.getAddressFactory().getDefaultAddressSpace(); body = func.getBody()
    sreg, blocks, heads = d["sreg"], d["blocks"], d["heads"]
    in_D = set(d["extra_ins"])
    for s in d["region"]:
        for ins in _instrs(program, blocks[s]): in_D.add(ins.getAddress().getOffset())
    # (2) entry -> dispatcher: state0 + gia tri bat bien (thanh ghi chi gan o entry)
    st = St(); set_reg(program, st, "sp", SP0, 8)
    ends = run_paths(program, func.getEntryPoint(), st, lambda a: a.getOffset() in heads, body)
    ends = [e for e in ends if e[0] == "stop"]
    if len(ends) != 1: return {"dispatcher": d, "error": "entry->dispatcher %d path" % len(ends)}
    st0 = ends[0][2]; s0 = reg_val(program, st0, sreg); H = ends[0][1].getOffset()
    if s0 is None: return None        # S ban dau khong phai hang (switch tren tham so, VM doc opcode) -> khong phai CFF
    # Trang thai BAT BIEN tai dispatcher = MEET (giao) moi trang thai quay ve dispatcher (diem bat dong).
    # Bat dau = st0 (sau entry); byte nao khac nhau giua cac back-edge -> TOP. Lap toi khi on dinh.
    inv = st0.copy()

    def map_state(s, h):
        st = inv.copy(); set_reg(program, st, sreg, s)
        r = run_paths(program, af.getAddress(h), st, lambda a: a.getOffset() not in in_D, body, 200, 4)
        tg = [e[1].getOffset() for e in r if e[0] == "stop"]
        return tg[0] if len(tg) == 1 else None

    for it_no in range(8):
        case_cache, back = {}, []
        def case_succ(c):
            if c in case_cache: return case_cache[c]
            r = run_paths(program, af.getAddress(c), inv, lambda a: a.getOffset() in heads, body)
            out = {"next": set(), "exit": 0, "unresolved": 0}
            for why, a, st in r:
                if why == "stop":
                    back.append(st); v = reg_val(program, st, sreg)
                    if v is None: out["unresolved"] += 1
                    else:
                        out["next"].add(v); arrive[v].add(a.getOffset())
                        # trang thai CU THE khi vao case cua S=v (MEET cac path toi): giu hang so do case
                        # TRUOC nap (vd khoa x12 cua stub chuoi) ma inv toan cuc da xoa -> emu chuoi theo case
                        arr_st[v] = st.copy() if v not in arr_st else St({k: x for k, x in arr_st[v].m.items() if st.m.get(k) == x})
                elif why in ("ret", "tailcall"): out["exit"] += 1
                else: out["unresolved"] += 1
            case_cache[c] = out; return out
        states, edges, default_states, unmapped = {}, collections.defaultdict(set), set(), set()
        arrive = collections.defaultdict(set); arrive[s0].add(H); arr_st = {s0: st0.copy()}
        todo = [s0]
        while todo:
            s = todo.pop()
            if s in states or s in default_states or s in unmapped: continue
            cs = {map_state(s, h) for h in arrive[s]}      # moi ban sao dispatcher phai cho CUNG case
            c = cs.pop() if len(cs) == 1 else None
            if c is None: unmapped.add(s); continue
            if c in blocks and _is_default(program, blocks[c]):
                default_states.add(s); continue
            states[s] = c
            for n in case_succ(c)["next"]: edges[c].add(n); todo.append(n)
        new = {k: v for k, v in inv.m.items() if all(b.m.get(k) == v for b in back)}
        if len(new) == len(inv.m): break
        inv = St(new)
    cases = sorted(set(states.values()))
    default_blocks = [s for s in blocks if s not in d["region"] and _is_default(program, blocks[s])]
    return {"meet_iters": it_no + 1, "dispatcher": d, "head": H, "heads": sorted(heads), "sreg": sreg, "state0": s0, "states": states,
            "edges": {c: sorted(v) for c, v in edges.items()}, "case_info": case_cache,
            "cases": cases, "default_states": sorted(default_states), "unmapped": sorted(unmapped),
            "default_blocks": default_blocks, "inv": inv, "arrive_state": arr_st}

def recovered_cc(res):
    """CC cua do thi khoi phuc: nut = ENTRY + case + EXIT; canh = ENTRY->case0, case->case, case->EXIT."""
    N = len(res["cases"]) + 2; E = 1
    for c in res["cases"]:
        nx = {res["states"][s] for s in res["edges"].get(c, []) if s in res["states"]}
        E += len(nx) + (1 if res["case_info"][c]["exit"] else 0)
    return {"N": N, "E": E, "cc": E - N + 2}

# ------------------------------------------------------------------ annotate (KHONG patch)
def annotate(flat, program, func, res):
    af = program.getAddressFactory().getDefaultAddressSpace()
    tx = program.startTransaction("deob_cff annotate"); n = 0
    try:
        bm = program.getBookmarkManager()
        h = af.getAddress(res["head"])
        flat.setPlateComment(h, "[deob-cff] DISPATCHER (CFF O-MVLL): bien trang thai %s, %d case, state0=0x%08x\n"
                                "  map state->case xem plate comment tung case" % (res["sreg"], len(res["cases"]), res["state0"]))
        bm.setBookmark(h, "Analysis", "deob-cff", "dispatcher"); n += 1
        inv = collections.defaultdict(list)
        for s, c in res["states"].items(): inv[c].append(s)
        for idx, c in enumerate(res["cases"]):
            nxt = []
            for s in res["edges"].get(c, []):
                tc = res["states"].get(s)
                nxt.append("0x%08x->case_%d@%s" % (s, res["cases"].index(tc), af.getAddress(tc)) if tc is not None
                           else "0x%08x->DEFAULT" % s)
            info = res["case_info"][c]
            txt = "[deob-cff] case_%d  state=%s\n  next: %s%s%s" % (
                idx, ",".join("0x%08x" % s for s in inv[c]), "; ".join(nxt) or "-",
                "\n  -> RETURN" if info["exit"] else "", "\n  (unresolved paths: %d)" % info["unresolved"] if info["unresolved"] else "")
            a = af.getAddress(c); flat.setPlateComment(a, txt)
            try: flat.createLabel(a, "cff_case_%d" % idx, False)
            except Exception: pass
            n += 1
        for b in res["default_blocks"]:
            a = af.getAddress(b)
            flat.setPlateComment(a, "[deob-cff] DefaultCase gia cua O-MVLL (ldr+blr vao byte rac, chong IDA) - khong bao gio chay")
            bm.setBookmark(a, "Analysis", "deob-cff", "fake default"); n += 1
    finally:
        program.endTransaction(tx, True)
    return n

def describe(res, af=None):
    lines = ["dispatcher=0x%x sreg=%s state0=0x%08x cases=%d default_states=%d unmapped=%d" % (
        res["head"], res["sreg"], res["state0"], len(res["cases"]), len(res["default_states"]), len(res["unmapped"]))]
    for idx, c in enumerate(res["cases"]):
        ss = [s for s, cc in res["states"].items() if cc == c]
        nx = ["case_%d" % res["cases"].index(res["states"][s]) if s in res["states"] else "?0x%08x" % s
              for s in res["edges"].get(c, [])]
        ci = res["case_info"][c]
        lines.append("  case_%-2d @0x%x state=%s -> %s%s%s" % (idx, c, ",".join("0x%08x" % s for s in ss),
                     ",".join(nx) or "-", " +RET" if ci["exit"] else "", " unresolved=%d" % ci["unresolved"] if ci["unresolved"] else ""))
    return "\n".join(lines)

def main():
    import deob_strings as D
    so, entry = sys.argv[1], sys.argv[2]
    with D.open_so(so) as flat:
        p = flat.getCurrentProgram(); f = D.find_entry(p, entry)
        res = analyze(flat, p, f)
        if res is None: print("[deob_cff] khong thay dispatcher CFF trong", entry); return
        if "error" in res: print("[deob_cff] loi:", res["error"]); return
        print(describe(res)); print("recovered CC:", recovered_cc(res))
        print("annotated:", annotate(flat, p, f, res))

if __name__ == "__main__": main()
