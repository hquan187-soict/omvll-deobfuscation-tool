#!/usr/bin/env python3
# deob_strings.py  ---  Tuan 6' (B3+hybrid) --- noi chunk NEON + va scalar-head hybrid
# plain[i]=cipher[i]^key[i%8]; key 8B LE tai dung tinh tu mov/movk (>2^32, khong hardcode).
# Chunk tail chuoi dai = halfword-padded (xx00xx00) -> DEINTERLEAVE lay byte chan -> XOR key[0:n].
# GHEP chunk theo KHOA (O-MVLL gan 1 khoa/chuoi; moi chunk cua 1 chuoi chung khoa).
# GUARD: chunk deint chi nhan neu co chunk direct CUNG KHOA -> chan false positive.
# --- TUAN 6' (hybrid) ---  chuoi ngan 4B: head ghi scalar `strb w,[buf]`, tail ghi NEON
#   `stur s,[buf,#1]`. Phase-1b thu head+tail voi RANG BUOC KEP (off=1 co dinh + head cung khoa tail)
#   -> giai 3 ca MISS ([?] , %s%s, LIC-) MA KHONG noi guard cu (duong moi song song).
# analyze_strings()=DOC ; annotate()=GHI (gop buffer/call-site, khong patch).

import sys, os, re, contextlib, collections
MASK64, MIN_LEN = (1 << 64) - 1, 3
STRING_FUNCS = {"strcmp","strncmp","strcasecmp","strncasecmp","strstr","strcpy",
                "strncpy","strcat","strncat","strlen","printf","fprintf","sprintf",
                "snprintf","puts","fputs","memcmp","__android_log_print"}
KEY_RE   = re.compile(r'^(movk|movz|mov)\s+([wx]\d+),#(?:0x)?([0-9a-fA-F]+)(?:,\s*LSL\s*#(\d+))?\s*$')
NEON_LDR = re.compile(r'^ldr\s+([qd])\d')
NEON_STR = re.compile(r'^str\s+[qds]\d')
# --- hybrid (Tuan 6') ---
STUR_S   = re.compile(r'^stur\s+s\d+,\[(\w+)(?:,\s*#(?:0x)?1)?\]$')   # chi offset #1
STRB_RE  = re.compile(r'^strb\s+(w\d+),\[(\w+)\]$')                   # offset 0 = head
EOR_RE   = re.compile(r'^eor\s+(w\d+),(w\d+),(w\d+)$')
LDRD_RE  = re.compile(r'^ldr\s+d\d+,\[(\w+),\s*#(?:0x)?([0-9a-fA-F]+)\]')
MOVB_RE  = re.compile(r'^mov\s+(w\d+),#(?:0x)?([0-9a-fA-F]+)$')

@contextlib.contextmanager
def open_so(so_path, project_dir=None):
    """Mo + auto-analyze 1 .so. project_dir=None: project tam (xoa sau khi xong).
    project_dir=<thu muc>: giu project Ghidra + LUU annotation (mo lai bang Ghidra GUI) -- dung boi `odeob deob --project`."""
    import pyghidra
    try: already = pyghidra.started()
    except Exception: already = False
    if not already: pyghidra.start()
    from ghidra.program.flatapi import FlatProgramAPI
    have_new = all(hasattr(pyghidra, n) for n in ("open_project","program_loader","program_context"))
    if have_new:
        import tempfile, shutil
        keep = project_dir is not None
        proj = os.path.abspath(project_dir) if keep else tempfile.mkdtemp(prefix="odeob_ghidra_")
        if keep: os.makedirs(proj, exist_ok=True)
        name = os.path.basename(so_path)
        try:
            with pyghidra.open_project(proj, "deob", create=True) as project:
                if project.getProjectData().getFile("/" + name) is not None:      # chay lai: thay ban cu
                    project.getProjectData().getFile("/" + name).delete()
                ld = pyghidra.program_loader().project(project).source(so_path).name(name)
                with ld.load() as lr: lr.save(pyghidra.task_monitor())
                with pyghidra.program_context(project, "/" + name) as program:
                    pyghidra.analyze(program)
                    sys.stderr.write("[open_so] API = current\n")
                    yield FlatProgramAPI(program)
                    if keep: program.save("odeob annotations", pyghidra.task_monitor())
        finally:
            if not keep: shutil.rmtree(proj, ignore_errors=True)
    else:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            with pyghidra.open_program(so_path) as flat:
                yield flat

def find_entry(program, name):
    fm = program.getFunctionManager()
    c = [f for f in fm.getFunctions(True) if f.getName() == name]
    real = [f for f in c if not f.isThunk() and not f.isExternal()]
    pool = real if real else c
    pool.sort(key=lambda f: f.getBody().getNumAddresses(), reverse=True)
    return pool[0] if pool else None

def rbytes(flat, addr, n): return bytes((x & 0xff) for x in flat.getBytes(addr, n))
def norm_reg(r): r = r.lower(); return ("x" + r[1:]) if r.startswith("w") else r

def collect_keys(instrs):
    acc, keys = {}, []
    for ins in instrs:
        m = KEY_RE.match(ins.toString())
        if not m: continue
        mn, reg, imm, sh = m.group(1), norm_reg(m.group(2)), int(m.group(3), 16), int(m.group(4) or 0)
        if mn in ("mov", "movz"):
            v = acc.get(reg)
            if v is not None and v > 0xFFFFFFFF: keys.append(v)
            acc[reg] = (imm << sh) & MASK64
        else:
            acc[reg] = (acc.get(reg, 0) | (imm << sh)) & MASK64
    for v in acc.values():
        if v > 0xFFFFFFFF: keys.append(v)
    return sorted(set(keys))

def printable(bs):
    if len(bs) == 0: return False
    for c in bs:
        if c in (9, 10, 13): continue
        if not (32 <= c < 127): return False
    return True

def esc(s): return s.replace("\\","\\\\").replace("\n","\\n").replace("\t","\\t").replace("\r","\\r")

def callee_of(ins, fm):
    for r in ins.getReferencesFrom():
        if r.getReferenceType().isCall():
            tf = fm.getFunctionAt(r.getToAddress())
            if tf: return tf.getName()
    return None

def decode_blob(cipher, keys, width):
    # Tra ve list (text, key, variant). direct = chuoi day; deint = tail halfword-padded.
    out = []
    for k in keys:
        key8 = (k).to_bytes(8, "little")
        pl = bytes(cipher[i] ^ key8[i % 8] for i in range(width))
        nul = pl.find(0); s = pl[:nul if nul >= 0 else width]
        if len(s) >= MIN_LEN and printable(s):
            out.append((s.decode("latin-1"), k, "direct")); break
    if width >= 2 and all(cipher[i] == 0 for i in range(1, width, 2)):
        even = bytes(cipher[0::2])
        for k in keys:
            key8 = (k).to_bytes(8, "little")
            pl = bytes(even[i] ^ key8[i % 8] for i in range(len(even)))
            nul = pl.find(0); s = pl[:nul if nul >= 0 else len(even)]
            if len(s) >= 1 and printable(s):
                out.append((s.decode("latin-1"), k, "deint")); break
    return out

def collect_scalar_heads(flat, instrs, keys, in_bss):
    # --- Phase-1b (Tuan 6') hybrid: scalar-head `strb w,[base]` + NEON-tail `stur s,[base,#1]`.
    # RANG BUOC KEP giu precision 100%:
    #   (1) off=1 co dinh cho tail (loai 'Jb; cua LIC- vi no can off=0);
    #   (2) khoa tail = khoa dung head (head = key8[0]^imm phai printable voi CUNG k);
    #   (3) dung MOT khoa duy nhat thoa ca hai -> khong co lua chon mo ho.
    heads = []
    for i, ins in enumerate(instrs):
        sm = STUR_S.match(ins.toString())
        if not sm: continue
        base = sm.group(1)
        # tail phai ghi .bss
        if not any(in_bss(r.getToAddress()) for r in ins.getReferencesFrom()
                   if r.getReferenceType().isWrite()):
            continue
        # blob ldr d gan nhat phia tren (<=25 lenh)
        blob = None
        for j in range(i, max(0, i - 25), -1):
            if not LDRD_RE.match(instrs[j].toString()): continue
            for r in instrs[j].getReferencesFrom():
                t = r.getToAddress(); b = flat.getCurrentProgram().getMemory().getBlock(t)
                if b and b.getName() == ".rodata":
                    raw = rbytes(flat, t, 8)
                    if all(raw[x] == 0 for x in range(1, 8, 2)): blob = raw
                    break
            if blob is not None: break
        if blob is None: continue
        even = bytes(blob[0::2])
        # head strb cung base, offset 0, phia tren site (<=20 lenh)
        head_imm = None
        for j in range(i, max(0, i - 20), -1):
            hm = STRB_RE.match(instrs[j].toString())
            if not hm or hm.group(2) != base: continue
            whead = hm.group(1)
            # truy eor w,w,wN va mov wN,#imm nuoi head
            for q in range(j, max(0, j - 8), -1):
                em = EOR_RE.match(instrs[q].toString())
                if not em or em.group(1) != whead: continue
                for p in range(q, max(0, q - 16), -1):
                    mm = MOVB_RE.match(instrs[p].toString())
                    if mm and mm.group(1) == em.group(3):
                        head_imm = int(mm.group(2), 16); break
                break
            break
        if head_imm is None: continue
        # thu moi khoa voi RANG BUOC KEP; nhan neu dung MOT khoa thoa
        cands = []
        for k in keys:
            key8 = k.to_bytes(8, "little")
            tail = bytes(even[x] ^ key8[(x + 1) % 8] for x in range(len(even)))
            nul = tail.find(0); tail = tail[:nul if nul >= 0 else len(tail)]
            hc = key8[0] ^ head_imm
            if len(tail) >= 1 and printable(tail) and (32 <= hc < 127):
                full = bytes([hc]) + tail
                cands.append((full.decode("latin-1"), k))
        if len(cands) == 1:
            text, k = cands[0]
            buf = None
            for j in range(i, max(0, i - 20), -1):
                hm = STRB_RE.match(instrs[j].toString())
                if hm and hm.group(2) == base:
                    for r in instrs[j].getReferencesFrom():
                        if in_bss(r.getToAddress()): buf = r.getToAddress(); break
                    break
            heads.append({"plain": text, "key": k, "variant": "hybrid",
                          "buf": buf, "ldr": ins.getAddress(), "n_chunks": 1,
                          "parts": [text]})
    return heads

# ============ B5 (Tuan 9): resolve buffer=None bang data-flow ============
# Dong co: mot so rec co buffer=None vi dia chi .bss dich cua lenh NEON store la
# REGISTER-INDIRECT: dia chi nam trong register (vd `adr x10,0x9070; stur s0,[x10,#1]`),
# KHONG phai PARAM ref truc tiep do Ghidra gan len lenh store. Phase-3 heuristic
# (quet NEON_STR co ref .bss) bo sot ca nay. B5 dung HighFunction + def-use (SSA)
# truy nguoc Varnode dia chi dich cua PcodeOp STORE ve 1 hang dia chi .bss duy nhat.
# NGUYEN TAC: khong chung minh duoc 1 dia chi .bss duy nhat -> giu None (precision > coverage).

def _decompile_high(program, func, timeout=60):
    """Decompile func -> HighFunction (SSA form). None neu that bai."""
    from ghidra.app.decompiler import DecompInterface
    from ghidra.util.task import TaskMonitor
    di = DecompInterface()
    di.openProgram(program)
    res = di.decompileFunction(func, timeout, TaskMonitor.DUMMY)
    if res is None or not res.decompileCompleted():
        return None
    return res.getHighFunction()


def _bss_offset_of(vn, bss_lookup):
    """Neu Varnode `vn` bieu dien MOT dia chi .bss (dang const trong space 'const',
    dang address thuc, hoac dang symbol) -> tra ve offset int cua .bss; nguoc lai None.

    Mau chot (tu probe p-code D10): Ghidra bieu dien dia chi global bang
    PTRSUB(0, 0x...) voi 0x... la Varnode kieu CONST (space='const'), KHONG phai
    isAddress(). Nen ta phai lay gia tri SO cua Varnode (getOffset) va thu dung no
    nhu dia chi trong default space, roi kiem .bss qua bss_lookup. Displacement nho
    (0x1, 0x8) se khong roi vao .bss -> tu dong bi loai.
    """
    try:
        if vn.isAddress():
            a = vn.getAddress()
            if a is not None and bss_lookup(a.getOffset()) is not None:
                return a.getOffset()
            return None
        if vn.isConstant():
            # gia tri so cua hang -> thu coi la dia chi .bss
            val = vn.getOffset()
            if bss_lookup(val) is not None:
                return val
    except Exception:
        pass
    return None


def _const_bss_from_varnode(vn, bss_lookup, _depth=0, _seen=None):
    """Truy nguoc def-use chain cua Varnode `vn` (dia chi dich cua STORE) ve tap
    cac dia chi .bss kha di. Tra ve set[int] (cac offset .bss).

    bss_lookup(offset:int) -> addr_obj|None : kiem 1 gia tri so co roi vao .bss khong.

    PcodeOp tren duong di:
      - vn la const/address bieu dien .bss -> {offset}.
      - COPY/CAST/INT_ZEXT/INT_SEXT/SUBPIECE -> theo input[0].
      - INT_ADD/PTRADD/PTRSUB -> base .bss (+ offset nho, khong doi buffer base);
        lay offset .bss tu input const .bss, bo cac input la displacement nho.
      - MULTIEQUAL (SSA phi node) -> HOP cac nhanh (co the NHIEU dia chi = shared buf).
      - khac/khong truy duoc -> bo (an toan).

    _seen chong de quy MULTIEQUAL. Luu y: _seen tinh theo (id(op)) de 2 nhanh phi
    cung tro ve 1 unique khong triet tieu nhau sai.
    """
    from ghidra.program.model.pcode import PcodeOp
    if _seen is None:
        _seen = set()
    if vn is None or _depth > 60:
        return set()

    out = set()

    # 1) Varnode truc tiep bieu dien .bss (const-space hoac address).
    direct = _bss_offset_of(vn, bss_lookup)
    if direct is not None:
        out.add(direct)
        return out

    # 2) Theo dinh nghia (getDef).
    defop = vn.getDef()
    if defop is None:
        return out
    key = id(defop)
    if key in _seen:
        return out
    _seen.add(key)

    op = defop.getOpcode()
    ins = defop.getInputs()

    if op in (PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT,
              PcodeOp.SUBPIECE):
        out |= _const_bss_from_varnode(ins[0], bss_lookup, _depth + 1, _seen)

    elif op in (PcodeOp.INT_ADD, PcodeOp.PTRADD, PcodeOp.PTRSUB):
        # Thu moi input. Input const .bss -> lay base; input khac -> truy tiep.
        for iv in ins:
            direct = _bss_offset_of(iv, bss_lookup)
            if direct is not None:
                out.add(direct)
            else:
                out |= _const_bss_from_varnode(iv, bss_lookup, _depth + 1, _seen)

    elif op == PcodeOp.MULTIEQUAL:
        # SSA phi node: HOP cac nhanh. Dung CHUNG _seen (Tuan D): ket qua la hop moi hang .bss
        # dat toi duoc, nen chung hay rieng cho cung tap; ban copy _seen cu bung no theo cap so nhan
        # tren ham bi CFF (dispatcher tao chuoi phi long nhau) -> treo o check_password str+bcf+fla.
        for iv in ins:
            out |= _const_bss_from_varnode(iv, bss_lookup, _depth + 1, _seen)

    elif op in (PcodeOp.LOAD,):
        pass  # dia chi lay tu bo nho -> khong chung minh -> bo.

    return out


def resolve_buffer_bss(program, func):
    """B5 --- Dung HighFunction tim tap dia chi .bss dich cho MOI lenh STORE.

    Tra ve list cac dict {store_off, bss_offsets:set[int]} cho tung STORE co >=1
    dia chi .bss truy duoc. Ben goi (phase-3b) quyet dinh map rec nao, theo nguyen
    tac precision > coverage (xem analyze_strings).
    """
    from ghidra.program.model.pcode import PcodeOp
    hf = _decompile_high(program, func)
    if hf is None:
        return []

    mem = program.getMemory()

    def bss_lookup(off):
        """off:int -> Address neu roi vao block .bss, nguoc lai None."""
        try:
            a = program.getAddressFactory().getDefaultAddressSpace().getAddress(off)
        except Exception:
            return None
        b = mem.getBlock(a)
        if b is not None and b.getName() == ".bss":
            return a
        return None

    stores = []
    ops = hf.getPcodeOps()
    while ops.hasNext():
        op = ops.next()
        if op.getOpcode() != PcodeOp.STORE:
            continue
        seq = op.getSeqnum().getTarget()
        if seq is None:
            continue
        dest = op.getInput(1)
        cands = _const_bss_from_varnode(dest, bss_lookup)
        if cands:
            stores.append({"store_off": seq.getOffset(),
                           "bss_offsets": cands})
    return stores

    af = program.getAddressFactory()
    ops = hf.getPcodeOps()
    while ops.hasNext():
        pcop = ops.next()
        if pcop.getOpcode() != PcodeOp.STORE:
            continue
        # STORE: input[0]=space id, input[1]=offset(dia chi dich), input[2]=value.
        seq_addr = pcop.getSeqnum().getTarget()
        if seq_addr is None:
            continue
        off = seq_addr.getOffset()
        if off not in store_addr_set:
            continue
        dest_vn = pcop.getInput(1)
        cands = _const_bss_from_varnode(dest_vn, in_bss)
        if len(cands) == 1:
            bss_off = next(iter(cands))
            try:
                result[off] = af.getDefaultAddressSpace().getAddress(bss_off)
            except Exception:
                pass
        # len != 1 -> khong map (giu None). Ghi so lieu o ben goi.
    return result


def analyze_strings(flat, program, func):
    mem = program.getMemory(); listing = program.getListing(); fm = program.getFunctionManager()
    instrs = list(listing.getInstructions(func.getBody(), True))
    def blk(a):
        b = mem.getBlock(a); return b.getName() if b else None
    def in_bss(a):
        b = mem.getBlock(a); return b is not None and b.getName() == ".bss"
    keys = collect_keys(instrs)

    # --- Phase 1: thu moi NEON blob .rodata -> decode thanh chunk ---
    blobs = []
    for ins in instrs:
        mm = NEON_LDR.match(ins.toString())
        if not mm: continue
        width = 16 if mm.group(1) == "q" else 8
        for r in ins.getReferencesFrom():
            t = r.getToAddress()
            if t is not None and blk(t) == ".rodata": blobs.append((ins.getAddress(), t, width))
    chunks, seen = [], set()
    for la, ba, width in blobs:
        if ba.getOffset() in seen: continue
        decs = decode_blob(rbytes(flat, ba, width), keys, width)
        if not decs: continue
        seen.add(ba.getOffset())
        for (text, k, variant) in decs:
            chunks.append({"plain": text, "key": k, "variant": variant, "blob": ba, "ldr": la})

    # --- Phase 2: GUARD deint-can-head + GROUP BY KEY -> noi chunk ---
    direct_keys = {c["key"] for c in chunks if c["variant"] == "direct"}
    chunks = [c for c in chunks if c["variant"] == "direct" or c["key"] in direct_keys]
    groups = collections.OrderedDict()
    for c in chunks: groups.setdefault(c["key"], []).append(c)
    recovered = []
    for k, cl in groups.items():
        cl.sort(key=lambda c: (0 if c["variant"] == "direct" else 1, c["ldr"].getOffset()))
        assembled = "".join(c["plain"] for c in cl)
        head = cl[0]
        recovered.append({"plain": assembled, "key": k, "blob": head["blob"], "ldr": head["ldr"],
                          "n_chunks": len(cl), "parts": [c["plain"] for c in cl]})

    # --- Phase 1b (Tuan 6'): hybrid scalar-head + NEON stur-tail (duong moi song song) ---
    hybrids = collect_scalar_heads(flat, instrs, keys, in_bss)

    # --- Phase 3: map buffer (.bss) theo head ldr (best-effort) + call-site ---
    for rec in recovered:
        la = rec["ldr"]; buf = None
        for ins in instrs:
            if ins.getAddress().getOffset() < la.getOffset(): continue
            # Tuan 10 (B4 phat hien, w10b4_emu_v3.log): dung o ranh gioi stub. Stub ket thuc bang
            # `b <shared-store>` (store register-indirect dung chung) -> quet tiep theo DIA CHI se vo
            # nham store cua stub KHAC (3 chuoi log_event gan sai 0x108be0). Qua call/jump/ret -> None.
            ft = ins.getFlowType()
            if ins.getAddress() != la and (ft.isCall() or ft.isTerminal() or
                                           (ft.isJump() and ft.isUnConditional())): break
            # Lot vao CODE DUNG CHUNG (lenh la dich nhay tu noi khac = diem hop luong): ref .bss Ghidra gan
            # tren store o day chi dung cho 1 path (vd [WARN] roi xuong block store chung 0x100900).
            if ins.getAddress() != la and any(r.getReferenceType().isJump() for r in
                    program.getReferenceManager().getReferencesTo(ins.getAddress())): break
            if not NEON_STR.match(ins.toString()): continue
            for r in ins.getReferencesFrom():
                if in_bss(r.getToAddress()): buf = r.getToAddress(); break
            if buf: break
        rec["buf"] = buf
    # hybrid da co buf san (dia chi strb head) -> dua vao recovered
    recovered.extend(hybrids)

    # --- Phase 3b (Tuan 9, B5): resolve buffer=None bang data-flow (HighFunction) ---
    # Chi dong toi rec con buffer=None (register-indirect). KHONG dung 12 rec da co buf.
    #
    # Co che (verify p-code D10): dia chi dich cua STORE la PTRSUB(0, .bss_const),
    # co the qua MULTIEQUAL (shared buffer). resolve_buffer_bss duyet MOI STORE, truy
    # nguoc dest Varnode -> tap dia chi .bss kha di.
    #
    # NGUYEN TAC GAN (precision > coverage, khong doan):
    #   - taken = cac .bss da thuoc rec co buf (loai ra).
    #   - Voi moi STORE, S' = {dia chi .bss cua store} - taken.
    #   - Chi coi 1 offset .bss la UNG VIEN hop le khi: (i) sau loai taken chi con
    #     dung 1 trong store do; (ii) size vung symbol .bss tai do >= len(plain)+1
    #     (du chua chuoi) -> bang chung do dai khop, khong phai suy dien loai tru thuan.
    #   - Gan cho rec None khi: 1 rec <-> 1 offset ung vien (song anh), khong mo ho.
    #     Mot offset duoc >1 rec nhan, hoac 1 rec co >1 offset ung vien -> KHONG gan.
    none_recs = [rec for rec in recovered if rec.get("buf") is None]
    b5_resolved = 0
    if none_recs:
        taken = set()
        for rec in recovered:
            b = rec.get("buf")
            if b is not None:
                try: taken.add(b.getOffset())
                except Exception: pass

        stores = resolve_buffer_bss(program, func)

        af = program.getAddressFactory().getDefaultAddressSpace()
        mem2 = program.getMemory()

        # Kich thuoc vung .bss tai 1 offset = khoang cach toi symbol .bss KE TIEP
        # (hoac het block). .bss la UNINIT nen Ghidra thuong khong tao Data -> ta
        # suy size tu layout symbol, giong objdump. Day la rang buoc CHONG nhan nham
        # guard byte (size 1) lam buffer chuoi.
        bss_block = None
        for b in mem2.getBlocks():
            if b.getName() == ".bss":
                bss_block = b
                break
        bss_sym_offsets = []
        if bss_block is not None:
            st = program.getSymbolTable()
            it = st.getSymbolIterator(True)
            lo = bss_block.getStart().getOffset(); hi = bss_block.getEnd().getOffset()
            while it.hasNext():
                sym = it.next()
                a = sym.getAddress()
                if a is None:
                    continue
                o = a.getOffset()
                if lo <= o <= hi:
                    bss_sym_offsets.append(o)
            bss_sym_offsets = sorted(set(bss_sym_offsets))
        bss_end = bss_block.getEnd().getOffset() + 1 if bss_block is not None else None

        def bss_region_size(off):
            # size = (symbol .bss ke tiep) - off ; het thi (bss_end) - off.
            if bss_end is None:
                return None
            nxt = None
            for o in bss_sym_offsets:
                if o > off:
                    nxt = o
                    break
            end = nxt if nxt is not None else bss_end
            sz = end - off
            return sz if sz > 0 else None

        # Thu tap cac offset .bss "chua bi chiem" tu moi store.
        free_offsets = []   # moi phan tu: set offset .bss sau loai taken
        for sdef in stores:
            s2 = set(o for o in sdef["bss_offsets"] if o not in taken)
            if len(s2) == 1:
                free_offsets.append(next(iter(s2)))

        # Ung vien cho tung rec: offset .bss co size >= len+1 (neu biet size).
        # Vi corpus hien chi 1 rec None, ta ghep theo do dai; tong quat: song anh.
        cand_for_rec = {}   # id(rec) -> list offset ung vien
        for rec in none_recs:
            need = len((rec.get("plain") or "").encode("latin-1", "replace")) + 1
            cands = []
            for off in set(free_offsets):
                sz = bss_region_size(off)
                if sz is None or sz >= need:   # size khop hoac khong xac dinh
                    cands.append(off)
            cand_for_rec[id(rec)] = cands

        # Gan khi song anh 1-1 va khong mo ho.
        # Dem moi offset duoc bao nhieu rec nhan.
        from collections import Counter
        off_claims = Counter()
        for cands in cand_for_rec.values():
            for off in set(cands):
                off_claims[off] += 1

        for rec in none_recs:
            cands = cand_for_rec.get(id(rec), [])
            uniq = [o for o in set(cands) if off_claims[o] == 1]
            if len(uniq) == 1:
                off = uniq[0]
                try:
                    rec["buf"] = af.getAddress(off)
                    rec["buf_via"] = "B5-dataflow"
                    b5_resolved += 1
                except Exception:
                    pass
            # nguoc lai -> giu None (shared buffer khong phan giai duoc / mo ho).
    # Ghi so lieu B5 vao ket qua (0 cung la ket qua hop le)


    calls = [(ins.getAddress(), callee_of(ins, fm)) for ins in instrs if ins.getFlowType().isCall()]
    def next_call(a):
        for ca, cn in calls:
            if ca.getOffset() > a.getOffset(): return ca, cn
        return None, None
    param_slots = {}
    for ins in instrs:
        for r in ins.getReferencesFrom():
            if r.getReferenceType().getName() == "PARAM" and in_bss(r.getToAddress()):
                ca, cn = next_call(ins.getAddress())
                param_slots[r.getToAddress().toString()] = (ca, cn)
    for rec in recovered:
        ps = param_slots.get(rec["buf"].toString()) if rec["buf"] else None
        rec["callsite"], rec["callee"] = (ps if ps else (None, None))
    return {"keys": keys, "blobs": blobs, "recovered": recovered,
            "param_slots": param_slots, "b5_resolved": b5_resolved}

def annotate(flat, program, recovered):
    by_buf, by_call = collections.OrderedDict(), collections.OrderedDict()
    for rec in recovered:
        if rec["buf"] is not None:
            d = by_buf.setdefault(rec["buf"].toString(), {"addr": rec["buf"], "plains": []})
            if rec["plain"] not in d["plains"]: d["plains"].append(rec["plain"])
        if rec["callsite"] is not None:
            c = by_call.setdefault(rec["callsite"].toString(),
                                   {"addr": rec["callsite"], "callee": rec["callee"], "plains": []})
            if rec["plain"] not in c["plains"]: c["plains"].append(rec["plain"])
    tx = program.startTransaction("deob_strings annotate")
    try:
        for key, d in by_buf.items():
            try:
                ps = d["plains"]
                if len(ps) == 1:
                    plate = '[deob] decrypted = "%s"' % esc(ps[0])
                    label = "s_" + re.sub(r'[^A-Za-z0-9_]', '_', ps[0])[:24]
                else:
                    plate = '[deob] shared buffer (path-dependent), one of: ' + " | ".join('"%s"' % esc(p) for p in ps)
                    label = "s_shared_" + key
                flat.setPlateComment(d["addr"], plate)
                try: flat.createLabel(d["addr"], label, True)
                except Exception: pass
            except Exception as e:
                print("    [annotate warn buf] %s : %s" % (key, e))
        for key, c in by_call.items():
            try:
                ps = c["plains"]; callee = c["callee"] or "call"
                if len(ps) == 1:
                    eol = '[deob] %s arg = "%s"' % (callee, esc(ps[0]))
                else:
                    eol = '[deob] %s arg (path-dependent), one of: ' % callee + " | ".join('"%s"' % esc(p) for p in ps)
                flat.setEOLComment(c["addr"], eol)
            except Exception as e:
                print("    [annotate warn call] %s : %s" % (key, e))
    finally:
        program.endTransaction(tx, True)

def main():
    so    = sys.argv[1] if len(sys.argv) > 1 else "build/libcheck_password_str.so"
    entry = sys.argv[2] if len(sys.argv) > 2 else "check_password"
    print("=" * 72); print("[deob_strings] %s  entry=%s" % (so, entry)); print("=" * 72)
    with open_so(so) as flat:
        from ghidra.util.task import TaskMonitor
        from ghidra.app.decompiler import DecompInterface
        program = flat.getCurrentProgram()
        func = find_entry(program, entry)
        if func is None: print("[!] khong tim thay ham", entry); return
        res = analyze_strings(flat, program, func)
        print("\n[1] keys:");  [print("    0x%016x" % k) for k in res["keys"]]
        annotate(flat, program, res["recovered"])
        print("\n[2] RECOVERED (assembled):")
        for r in res["recovered"]:
            tag = ("hybrid" if r.get("n_chunks") == 1 and r.get("parts") == [r["plain"]] and
                   r.get("blob") is None else
                   ("FULL-join(%d)" % r["n_chunks"] if r["n_chunks"] > 1 else "single"))
            via = " (B5)" if r.get("buf_via") == "B5-dataflow" else ""
            print('    buffer=%s%s "%s" [%s] key=0x%016x %s(%s)'
                  % (r["buf"], via, esc(r["plain"]), tag, r["key"],
                     r["callee"] or "-", r["callsite"] or "-"))
        di = DecompInterface(); di.openProgram(program)
        dr = di.decompileFunction(func, 60, TaskMonitor.DUMMY)
        print("\n[3] DECOMPILE:\n")
        print(dr.getDecompiledFunction().getC() if dr and dr.decompileCompleted() else "(fail)")
        nbuf = sum(1 for r in res["recovered"] if r.get("buf") is not None)
        print("\n[SUMMARY] recovered=%d param_slots=%d buffer_resolved=%d/%d  B5_added=%d"
              % (len(res["recovered"]), len(res["param_slots"]),
                 nbuf, len(res["recovered"]), res.get("b5_resolved", 0)))

if __name__ == "__main__": main()
