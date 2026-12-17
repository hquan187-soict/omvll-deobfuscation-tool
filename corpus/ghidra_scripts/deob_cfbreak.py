#!/usr/bin/env python3
"""
deob_cfbreak.py --- Tuan 8 --- O-MVLL ControlFlowBreaking deobfuscation-assist
Ghidra PyGhidra script (CPython 3). Dat tai corpus/ghidra_scripts/.

Chay tu ./corpus/ (macOS, qua venv pyghidra):
    Single file:  python ghidra_scripts/deob_cfbreak.py single <path.so> [entry_func]
    Validate GT:  python ghidra_scripts/deob_cfbreak.py validate <path.so> <func> \
                      --gt bcf_ground_truth.json
    Corpus eval:  python ghidra_scripts/deob_cfbreak.py eval \
                      --dir . --manifest manifest.json --gt bcf_ground_truth.json

=== CO CHE (verify tren binary D8, SPEC-CONTROL-FLOW-BREAKING.md) ===

O-MVLL v1.9.1 ControlFlowBreaking (default config) = CloneFunction + stack
indirection thuan (KHONG MBA/OpaqueConstants). Moi ham bi obfuscate sinh ra:

  (A) WRAPPER  --- ham goc (STB_GLOBAL, giu ten), 32B = 8 lenh ARM64:
        0: NOP
        1: ADR  x8, <clone>            <- tro toi clone
        2: STR  x8, [sp, #-16]!        <- push clone_addr len stack
        3: ADD  x8, x8, #0x20          <- x8 = clone + prologue_size = real_entry
        4: STR  x8, [sp, #8]           <- ghi real_entry len stack[8]
        5: LDR  x?, [sp, #8]           <- load real_entry vao register
        6: ADD  sp, sp, #0x10          <- restore stack
        7: BR   x?                     <- nhay den real_entry
      Ghidra KHONG const-prop qua store/load stack -> BR target unknown -> CFG dut.

  (B) CLONE    --- <func>.N (STB_LOCAL, N=1 hoac 7), chua:
        [0x00 .. 0x20)  fake prologue 32B = 8 word CUNG (1 template moi ham)
        [0x20 .. end )  real code (logic that, wrapper nhay vao day)
      Word 6-7 cua prologue = invalid opcode -> crash linear disassembly.

Chien luoc: ANNOTATE, KHONG PATCH.
  find_wrappers()  = W8.1  thu wrapper (scan FunctionManager + listing)
  resolve_target() = W8.2  decode ADR+ADD truc tiep -> real_entry
  annotate_cfbreak()= W8.3 plate comment + bookmark + to mau (khong doi byte)
  eval_cfbreak()   = W8.4  harness: confusion matrix + so ground truth

Tai dung: open_so() tu detect_omvll.py; decode_adr/add/br tu cfg_diff.py.

Version: 1.0
"""

import sys, os, re, json, time, contextlib

# ============ CONSTANTS ============

# Template fake prologue cung (1 template cho MOI ham, verify 3/3 D8).
# Hex lien tuc, little-endian trong file:
#   10000010 f9400c20 58000041 d63f0220 58000041 d63f0660 a2f2fff1 c2e2fff8
FAKE_PROLOGUE_HEX = ("10000010200c40f94100005820023fd6"
                     "4100005860063fd6f1fff2a2f8ffe2c2")
FAKE_PROLOGUE_BYTES = bytes.fromhex(FAKE_PROLOGUE_HEX)
PROLOGUE_SIZE_EXPECTED = 0x20          # 32B = 8 word
WRAPPER_SIZE = 0x20                     # 32B = 8 instruction
NOP_WORD = 0xD503201F

# Mau mau sac cho annotate (java.awt.Color init o runtime)
COLOR_WRAPPER = (0xFF, 0xC8, 0xC8)      # do nhat  -- wrapper
COLOR_PROLOGUE = (0xC8, 0xC8, 0xC8)     # xam      -- fake prologue
COLOR_CLONE_BODY = (0xC8, 0xFF, 0xC8)   # xanh la  -- real code

# ============ open_so (tai dung tu detect_omvll.py) ============

@contextlib.contextmanager
def open_so(so_path):
    """Mo .so bang PyGhidra, tuong thich ca API moi lan cu."""
    import pyghidra
    try:
        already = pyghidra.started()
    except Exception:
        already = False
    if not already:
        pyghidra.start()
    from ghidra.program.flatapi import FlatProgramAPI
    have_new = all(hasattr(pyghidra, n)
                   for n in ("open_project", "program_loader", "program_context"))
    if have_new:
        import tempfile, shutil
        proj = tempfile.mkdtemp(prefix="odeob_cfb_")
        name = os.path.basename(so_path)
        try:
            with pyghidra.open_project(proj, "cfbreak", create=True) as project:
                ld = (pyghidra.program_loader()
                      .project(project).source(so_path).name(name))
                with ld.load() as lr:
                    lr.save(pyghidra.task_monitor())
                with pyghidra.program_context(project, "/" + name) as program:
                    pyghidra.analyze(program)
                    sys.stderr.write("[open_so] deob_cfbreak, API = current\n")
                    yield FlatProgramAPI(program)
        finally:
            shutil.rmtree(proj, ignore_errors=True)
    else:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            with pyghidra.open_program(so_path) as flat:
                yield flat


# ============ ARM64 decoders (tai dung tu cfg_diff.py) ============
# Khac cfg_diff.py o cho: cfg_diff decode tu raw ELF bytes nen ADR target =
# wrapper_addr + 4 + imm. O day ta co DIA CHI THUC cua tung lenh trong Ghidra
# (da cong image base), nen ADR target = dia_chi_lenh_ADR + imm. Ket qua la
# dia chi Ghidra that, dung thang de getFunctionAt/createBookmark.

def decode_add_imm(word):
    """ADD Xd, Xn, #imm12 (sf=1,shift=00) -> (rd, rn, imm12) hoac None."""
    if (word & 0xFFC00000) == 0x91000000:
        imm12 = (word >> 10) & 0xFFF
        rn    = (word >>  5) & 0x1F
        rd    =  word        & 0x1F
        return rd, rn, imm12
    return None


def decode_br(word):
    """BR Xn -> register index hoac None."""
    if (word & 0xFFFFFC1F) == 0xD61F0000:
        return (word >> 5) & 0x1F
    return None


def decode_adr(word):
    """ADR Xd, <label> -> (rd, imm21_signed) hoac None (KHONG phai ADRP)."""
    if (word & 0x9F000000) == 0x10000000:   # op=0 (ADR, khong phai ADRP op=1)
        rd    = word & 0x1F
        immlo = (word >> 29) & 0x3
        immhi = (word >>  5) & 0x7FFFF
        imm21 = (immhi << 2) | immlo
        if imm21 & (1 << 20):
            imm21 -= (1 << 21)
        return rd, imm21
    return None


def decode_adrp(word):
    """ADRP Xd, <page> -> (rd, imm21_signed_pages) hoac None."""
    if (word & 0x9F000000) == 0x90000000:   # op=1 (ADRP)
        rd    = word & 0x1F
        immlo = (word >> 29) & 0x3
        immhi = (word >>  5) & 0x7FFFF
        imm21 = (immhi << 2) | immlo
        if imm21 & (1 << 20):
            imm21 -= (1 << 21)
        return rd, imm21
    return None


# ============ Ghidra byte/instruction helpers ============

def word_at(flat, addr):
    """Doc 4 byte little-endian tai addr -> int (unsigned 32-bit)."""
    bs = flat.getBytes(addr, 4)
    return ((bs[0] & 0xff)        | ((bs[1] & 0xff) << 8)
            | ((bs[2] & 0xff) << 16) | ((bs[3] & 0xff) << 24)) & 0xFFFFFFFF


def bytes_at(flat, addr, n):
    return bytes((x & 0xff) for x in flat.getBytes(addr, n))


# ============ W8.1 --- find_wrappers() ============

def _instr_words(flat, listing, func):
    """Tra ve list (instruction, word32) cho 8 lenh dau cua func, theo
    dia chi tang dan. None neu khong doc du 8 word."""
    body = func.getBody()
    instrs = list(listing.getInstructions(body, True))
    if len(instrs) < 8:
        return None
    out = []
    for ins in instrs[:8]:
        out.append((ins, word_at(flat, ins.getAddress())))
    return out


def _match_wrapper_words(words):
    """Kiem tra 8 word co khop pattern wrapper khong. Chi rang buoc cac slot
    co dinh (NOP, ADR, ADD, BR + stack indirection). Register BR/LDR duoc phep
    thay doi. Tra ve dict decode neu khop, None neu khong.

    Slot:
      0 NOP            (byte-exact)
      1 ADR x?, label  (decode_adr)
      2 STR x?,[sp,#-16]!  = 0xF81F0FE8 (chi check pre-index store 16B; ta
                             check bang mask mem de chap register phu)
      3 ADD x?,x?,#imm12 (decode_add_imm) -> prologue_size
      4 STR x?,[sp,#8]
      5 LDR x?,[sp,#8]
      6 ADD sp,sp,#0x10 = 0x910043FF (byte-exact)
      7 BR  x?          (decode_br)
    """
    w = [x[1] for x in words]

    # Slot 0-1: nap dia chi clone, co 2 dang (cung 8 lenh, cung 32 byte):
    #   Dang A (linker da relax):  NOP ; ADR  x8, <clone>
    #   Dang B (linker KHONG relax): ADRP x8, <page> ; ADD x8, x8, #lo12
    # Ca hai deu cho cung ket qua: x8 = dia chi clone. Quan sat: classify_number,
    # sum_digits_checksum, validate_license = dang A; verify_token (app_security.c) = dang B.
    form = None
    adr = None
    adrp_info = None
    if w[0] == NOP_WORD:
        adr = decode_adr(w[1])
        if adr is None:
            return None
        form = "adr"
    else:
        ap = decode_adrp(w[0])
        lo = decode_add_imm(w[1])
        if ap is None or lo is None:
            return None
        if not (lo[0] == ap[0] and lo[1] == ap[0]):   # ADD x8,x8,#lo12 cung thanh ghi voi ADRP
            return None
        adrp_info = (ap[0], ap[1], lo[2])             # (rd, imm_pages, lo12)
        adr = (ap[0], 0)                              # giu cho khoa 'adr_reg'
        form = "adrp_add"
    # Slot 3: ADD #imm (prologue_size)
    add = decode_add_imm(w[3])
    if add is None:
        return None
    # Slot 7: BR
    br = decode_br(w[7])
    if br is None:
        return None
    # Slot 6: ADD sp, sp, #0x10 (restore) -- byte exact, chong false positive
    if w[6] != 0x910043FF:
        return None
    # Slot 2 & 4 & 5: stack store/load. Kiem tra opcode ho (bo qua register):
    #   STR x?, [sp,#-16]! : 1111 1000 0001 1111 0000 1111 111 Rt  -> mask low 5 bit
    #   STR x?, [sp,#8]    : 1111 1001 0000 0000 0000 0111 111 Rt
    #   LDR x?, [sp,#8]    : 1111 1001 0100 0000 0000 0111 111 Rt
    if (w[2] & 0xFFFFFFE0) != 0xF81F0FE0:   # STR pre-index [sp,#-16]!
        return None
    if (w[4] & 0xFFFFFFE0) != 0xF90007E0:   # STR [sp,#8]
        return None
    if (w[5] & 0xFFFFFFE0) != 0xF94007E0:   # LDR [sp,#8]
        return None

    rd_adr, imm = adr
    _, _, prologue_size = add
    return {
        "adr_reg": rd_adr,
        "adr_imm": imm,
        "prologue_size": prologue_size,
        "br_reg": br,
        "form": form,
        "adrp_info": adrp_info,
    }


def find_wrappers(flat, program):
    """W8.1 --- Scan toan bo function, tim wrapper 8-instruction.

    Bat 2 nguon theo luu y ky thuat trong mega-prompt:
      (1) FunctionManager.getFunctions() --- wrapper la ham global, thuong co.
      (2) Neu Ghidra khong tao function cho dia chi nao do (bi inline/thunk/bo
          qua), ta KHONG scan toan listing mu quang o day --- thay vao do dua
          vao symbol global + size 32. Nhung vi wrapper giu STB_GLOBAL va ten
          goc, FunctionManager gan nhu luon thay. Ta van loc bang size+pattern.

    Tra ve list dict:
      {func_name, wrapper_addr, wrapper_func, clone_addr, adr_offset,
       prologue_size, real_entry, br_reg, adr_reg}  (real_entry dien o W8.2).
    """
    listing = program.getListing()
    fm = program.getFunctionManager()
    wrappers = []
    seen_addr = set()

    for func in fm.getFunctions(True):
        if func.isExternal():
            continue
        entry = func.getEntryPoint()
        if entry.getOffset() in seen_addr:
            continue

        words = _instr_words(flat, listing, func)
        if words is None:
            continue
        m = _match_wrapper_words(words)
        if m is None:
            continue

        seen_addr.add(entry.getOffset())
        if m["form"] == "adr":
            adr_ins_addr = words[1][0].getAddress()   # dia chi lenh ADR (slot 1)
            # clone_addr = dia_chi_lenh_ADR + imm (PC-relative, da la addr Ghidra)
            clone_addr = adr_ins_addr.add(m["adr_imm"])
        else:
            adr_ins_addr = words[0][0].getAddress()   # dia chi lenh ADRP (slot 0)
            _rd, pages, lo12 = m["adrp_info"]
            base = adr_ins_addr.getOffset() & ~0xFFF
            target = base + (pages << 12) + lo12
            clone_addr = adr_ins_addr.add(target - adr_ins_addr.getOffset())

        wrappers.append({
            "func_name":     func.getName(),
            "wrapper_addr":  entry,
            "wrapper_func":  func,
            "adr_ins_addr":  adr_ins_addr,
            "adr_reg":       "x%d" % m["adr_reg"],
            "adr_offset":    m["adr_imm"],
            "clone_addr":    clone_addr,
            "prologue_size": m["prologue_size"],
            "br_reg":        "x%d" % m["br_reg"],
            "real_entry":    None,     # dien o resolve_target (W8.2)
            "clone_name":    None,
            "unresolved":    None,
        })
    return wrappers


# ============ W8.2 --- resolve_target() ============

def resolve_target(flat, program, w):
    """W8.2 --- Tu wrapper (da decode ADR o W8.1), hoan tat:
       real_entry = clone_addr + prologue_size.

    Da co clone_addr + prologue_size tu find_wrappers (decode ADR+ADD truc tiep,
    KHONG can HighFunction/Varnode vi co che la stack indirection thuan). Ham nay:
      - Xac nhan prologue_size == 0x20 (neu khac -> log warning, van tinh).
      - Tinh real_entry.
      - Tra ten clone symbol (local) tai clone_addr neu co.
      - Fallback: neu clone_addr nam ngoai memory hoac ADRP thay ADR -> None.

    Cap nhat w tai cho; tra ve True neu resolve OK, False neu unresolved.
    """
    mem = program.getMemory()
    clone_addr = w["clone_addr"]
    psize = w["prologue_size"]

    # Fallback 1: clone_addr phai nam trong vung memory hop le
    if not mem.contains(clone_addr):
        w["unresolved"] = "clone_addr 0x%x ngoai memory" % clone_addr.getOffset()
        return False

    # Fallback 2: prologue_size bat thuong -> van tinh nhung ghi canh bao
    #   (cau hinh nang cao OpaqueConstants co the doi -> KHONG fail silently)
    if psize != PROLOGUE_SIZE_EXPECTED:
        w["warn"] = ("prologue_size=0x%x != 0x20 (co the config nang cao); "
                     "van tinh real_entry nhung can review" % psize)

    real_entry = clone_addr.add(psize)
    if not mem.contains(real_entry):
        w["unresolved"] = "real_entry 0x%x ngoai memory" % real_entry.getOffset()
        return False

    w["real_entry"] = real_entry

    # Ten clone symbol (local) tai clone_addr -- best effort
    st = program.getSymbolTable()
    syms = st.getSymbols(clone_addr)
    clone_name = None
    for s in syms:
        nm = s.getName()
        # Clone cua O-MVLL: <func>.N . Uu tien symbol co suffix ".so"
        if re.match(r'.+\.\d+$', nm):
            clone_name = nm
            break
        if clone_name is None:
            clone_name = nm
    w["clone_name"] = clone_name
    return True


def check_fake_prologue(flat, program, clone_addr):
    """So 32 byte tai clone_addr voi template cung. Tra ve (matched, actual_hex)."""
    mem = program.getMemory()
    if not mem.contains(clone_addr):
        return False, None
    try:
        raw = bytes_at(flat, clone_addr, PROLOGUE_SIZE_EXPECTED)
    except Exception:
        return False, None
    return (raw == FAKE_PROLOGUE_BYTES), raw.hex()


# ============ W8.3 --- annotate_cfbreak() ============

def _color(flat, program, addr, rgb):
    """To mau nen CodeUnit tai addr.

    Chay headless (khong co Tool/ColorizingService) nen ta luu ARGB vao mot
    IntPropertyMap ten 'deob_color'. Khi SV mo chuong trinh trong Ghidra GUI,
    mot script phu (hoac tay) co the doc property nay va apply setBackgroundColor.
    Day la cach khong-GUI de "ghi y dinh to mau" ma khong fail annotate.
    Loi bat ky -> bo qua (mau la phu tro, khong bat buoc)."""
    try:
        from java.awt import Color
        col = Color(rgb[0], rgb[1], rgb[2])
        pm = program.getUsrPropertyManager()
        ipm = pm.getIntPropertyMap("deob_color")
        if ipm is None:
            ipm = pm.createIntPropertyMap("deob_color")
        ipm.add(addr, col.getRGB())
        return True
    except Exception:
        return False


def annotate_cfbreak(flat, program, results):
    """W8.3 --- Annotate wrapper / fake prologue / clone. KHONG patch bytes.

    - Wrapper   : plate comment + bookmark (ANALYSIS) + mau do.
    - Fake prol.: plate comment (neu match template) + bookmark + mau xam.
    - Clone body: plate comment (real logic) + mau xanh.
    - Stack note: EOL comment tai lenh STR pre-index (wrapper cuop 16B stack).

    Ghi nhan so luong annotate thanh cong (de eval/log).
    """
    from ghidra.program.model.symbol import SourceType
    try:
        from ghidra.program.model.listing import BookmarkType
        BM_ANALYSIS = BookmarkType.ANALYSIS
    except Exception:
        BM_ANALYSIS = "Analysis"

    listing = program.getListing()
    bm_mgr = program.getBookmarkManager()
    n_ann = 0

    tx = program.startTransaction("deob_cfbreak annotate")
    try:
        for w in results:
            if w.get("real_entry") is None:
                # unresolved -- van danh dau wrapper de analyst biet
                try:
                    cu = listing.getCodeUnitAt(w["wrapper_addr"])
                    if cu:
                        cu.setComment(
                            cu.PLATE_COMMENT,
                            "[OMVLL-BCF] Wrapper (UNRESOLVED): %s"
                            % (w.get("unresolved") or "khong decode duoc target"))
                        bm_mgr.setBookmark(w["wrapper_addr"], BM_ANALYSIS,
                                           "OMVLL-BCF", "wrapper unresolved")
                        n_ann += 1
                except Exception as e:
                    print("    [annotate warn unresolved] %s: %s"
                          % (w["func_name"], e))
                continue

            real_entry = w["real_entry"]
            clone_addr = w["clone_addr"]
            clone_name = w.get("clone_name") or ("clone@0x%x" % clone_addr.getOffset())

            # --- Wrapper plate comment + bookmark + mau ---
            try:
                cu = listing.getCodeUnitAt(w["wrapper_addr"])
                if cu:
                    cu.setComment(
                        cu.PLATE_COMMENT,
                        "[OMVLL-BCF] Wrapper -> real code at 0x%x in %s"
                        % (real_entry.getOffset(), clone_name))
                    bm_mgr.setBookmark(w["wrapper_addr"], BM_ANALYSIS, "OMVLL-BCF",
                                       "wrapper -> 0x%x" % real_entry.getOffset())
                    _color(flat, program, w["wrapper_addr"], COLOR_WRAPPER)
                    n_ann += 1
                # EOL note ve stack indirection tai lenh STR pre-index (slot 2)
                str_pre = w["wrapper_addr"].add(8)   # slot 2 = +0x08
                cu2 = listing.getCodeUnitAt(str_pre)
                if cu2:
                    cu2.setComment(
                        cu2.EOL_COMMENT,
                        "[OMVLL-BCF] stack indirection: push clone_addr, "
                        "+0x%x=real_entry, BR %s (Ghidra khong const-prop qua stack)"
                        % (w["prologue_size"], w["br_reg"]))
            except Exception as e:
                print("    [annotate warn wrapper] %s: %s" % (w["func_name"], e))

            # --- Fake prologue plate comment + bookmark + mau ---
            try:
                matched, actual = check_fake_prologue(flat, program, clone_addr)
                cu = listing.getCodeUnitAt(clone_addr)
                tag = "Fake prologue (32B junk)" if matched \
                      else "Fake prologue? (khong khop template)"
                if cu:
                    cu.setComment(
                        cu.PLATE_COMMENT,
                        "[OMVLL-BCF] %s -- skip toi real code tai 0x%x"
                        % (tag, real_entry.getOffset()))
                    bm_mgr.setBookmark(clone_addr, BM_ANALYSIS, "OMVLL-BCF",
                                       tag)
                    _color(flat, program, clone_addr, COLOR_PROLOGUE)
                    n_ann += 1
                if not matched:
                    print("    [warn] fake prologue tai 0x%x khong khop template"
                          % clone_addr.getOffset())
            except Exception as e:
                print("    [annotate warn prologue] %s: %s" % (w["func_name"], e))

            # --- Clone real-code plate comment + mau ---
            try:
                cu = listing.getCodeUnitAt(real_entry)
                if cu:
                    cu.setComment(
                        cu.PLATE_COMMENT,
                        "[OMVLL-BCF] Real logic (clone of %s). "
                        "Entry after 0x%x prologue. Wrapper: %s"
                        % (w["func_name"], w["prologue_size"], w["func_name"]))
                    bm_mgr.setBookmark(real_entry, BM_ANALYSIS, "OMVLL-BCF",
                                       "real entry of %s" % w["func_name"])
                    _color(flat, program, real_entry, COLOR_CLONE_BODY)
                    n_ann += 1
            except Exception as e:
                print("    [annotate warn clone] %s: %s" % (w["func_name"], e))

    finally:
        program.endTransaction(tx, True)

    return n_ann


# ============ analyze() / annotate() theo khung deob_strings.py ============

def analyze(flat, program):
    """DOC: tim wrapper (W8.1) + resolve real_entry (W8.2). Khong ghi gi."""
    wrappers = find_wrappers(flat, program)
    resolved = 0
    for w in wrappers:
        if resolve_target(flat, program, w):
            resolved += 1
    return {
        "wrappers": wrappers,
        "n_wrappers": len(wrappers),
        "n_resolved": resolved,
        "n_unresolved": len(wrappers) - resolved,
    }


# ============ W8.4 --- eval_cfbreak() ============

def _norm_hex_addr(s):
    """'0x5b8' -> 0x5b8 (int). Chap None."""
    if s is None:
        return None
    return int(s, 16)


def eval_cfbreak(corpus_dir, manifest_path, gt_path):
    """W8.4 --- Harness eval tren toan bo corpus.

    (a) Wrapper detection: TP/FP/FN o muc file (va liet ke muc ham).
        - _bcf  -> expect >=1 wrapper.
        - clean -> expect 0 wrapper (FP phai = 0).
        - _str  -> expect 0 wrapper (FP phai = 0).
    (b) real_entry resolve: so voi bcf_ground_truth.json (dia chi file-relative;
        Ghidra cong image base 0x00100000 -> ta so bang OFFSET tuong doi, tru base).
    (c) fake prologue identification: 32B match template.
    """
    with open(manifest_path) as f:
        man = json.load(f)
    with open(gt_path) as f:
        gt_doc = json.load(f)

    # Map ground truth theo func_name -> dict
    gt_map = {g["function"]: g for g in gt_doc.get("ground_truth", [])
              if "error" not in g}

    IMAGE_BASE = 0x00100000   # khung headless deob_strings/detect dung base nay

    # Phan loai variant
    bcf_files, clean_files, str_files = [], [], []
    for fn in man.get("functions", []):
        for v in fn.get("variants", []):
            techs = v.get("techniques") or []
            so = v["so"]
            base = os.path.basename(so)
            for cand in (so, os.path.join(corpus_dir, base),
                         os.path.join(corpus_dir, "build", base)):
                if os.path.exists(cand):
                    so = cand
                    break
            vid = v.get("id", "?")
            rec = (fn["entry_symbol"], so, vid)
            if techs == ["ControlFlowBreaking"]:
                bcf_files.append(rec)
            elif not techs:
                clean_files.append(rec)
            elif "StringEncoding" in techs and "ControlFlowBreaking" not in techs:
                str_files.append(rec)

    sep = "=" * 84
    print(sep)
    print("[deob_cfbreak] CORPUS EVALUATION --- Tuan 8 W8.4")
    print("  BCF (expect >=1 wrapper):  %d files" % len(bcf_files))
    print("  clean (expect 0 wrapper):  %d files" % len(clean_files))
    print("  _str  (expect 0 wrapper):  %d files" % len(str_files))
    print(sep)

    tp = fp = tn = fn_ = 0
    resolve_ok = resolve_bad = 0
    prologue_ok = prologue_bad = 0
    t_total = 0.0

    def run_one(entry, so, vid, expect_wrapper):
        nonlocal tp, fp, tn, fn_, resolve_ok, resolve_bad
        nonlocal prologue_ok, prologue_bad, t_total
        if not os.path.exists(so):
            print("  [!] missing: %s" % so)
            return
        t0 = time.perf_counter()
        with open_so(so) as flat:
            program = flat.getCurrentProgram()
            res = analyze(flat, program)
            # fake prologue check cho moi wrapper resolved
            for w in res["wrappers"]:
                if w.get("real_entry") is not None:
                    matched, _ = check_fake_prologue(flat, program, w["clone_addr"])
                    if matched:
                        prologue_ok += 1
                    else:
                        prologue_bad += 1
            # so real_entry voi ground truth
            per_func_check = []
            for w in res["wrappers"]:
                g = gt_map.get(w["func_name"])
                if g is None or w.get("real_entry") is None:
                    continue
                gt_real = _norm_hex_addr(g.get("real_entry"))
                got_rel = w["real_entry"].getOffset() - IMAGE_BASE
                match = (got_rel == gt_real)
                if match:
                    resolve_ok += 1
                else:
                    resolve_bad += 1
                per_func_check.append(
                    (w["func_name"], got_rel, gt_real, match))
        dt = time.perf_counter() - t0
        t_total += dt

        n_wr = res["n_wrappers"]
        got_wrapper = n_wr > 0
        if expect_wrapper:
            if got_wrapper:
                tp += 1
            else:
                fn_ += 1
        else:
            if got_wrapper:
                fp += 1
            else:
                tn += 1

        flag = ""
        if expect_wrapper and not got_wrapper:
            flag = "<-- MISS"
        if (not expect_wrapper) and got_wrapper:
            flag = "<-- FP!"
        names = [w["func_name"] for w in res["wrappers"]]
        print("  %-28s  wrappers=%d resolved=%d  %.3fs  %s  %s"
              % (vid, n_wr, res["n_resolved"], dt, names, flag))
        for (nm, got, exp, ok) in per_func_check:
            print("        real_entry %-20s got=0x%x  gt=0x%x  %s"
                  % (nm, got, exp, "OK" if ok else "MISMATCH <--"))

    print("\n[BCF samples --- expect DETECTED]")
    for entry, so, vid in bcf_files:
        run_one(entry, so, vid, expect_wrapper=True)

    print("\n[CLEAN samples --- expect 0 wrapper]")
    for entry, so, vid in clean_files:
        run_one(entry, so, vid, expect_wrapper=False)

    print("\n[_str samples --- expect 0 wrapper]")
    for entry, so, vid in str_files:
        run_one(entry, so, vid, expect_wrapper=False)

    # Confusion matrix
    n_total = tp + fp + tn + fn_
    prec = tp / (tp + fp) if (tp + fp) else 1.0
    rec  = tp / (tp + fn_) if (tp + fn_) else 0.0
    f1   = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0

    print("\n" + sep)
    print("[CONFUSION MATRIX] wrapper detection (file level, n=%d)" % n_total)
    print("                    Predicted")
    print("                  WRAPPER   NONE")
    print("  Actual  BCF      %3d       %3d" % (tp, fn_))
    print("          CLEAN    %3d       %3d" % (fp, tn))
    print()
    print("  Precision = %d/%d = %.1f%%" % (tp, tp + fp, 100 * prec))
    print("  Recall    = %d/%d = %.1f%%" % (tp, tp + fn_, 100 * rec))
    print("  F1        = %.3f" % f1)
    print("  FP (clean/_str nham thanh wrapper) = %d" % fp)
    print("  FN (BCF bi bo sot)                 = %d" % fn_)

    print("\n[REAL_ENTRY RESOLVE vs ground truth]")
    print("  Dung  = %d" % resolve_ok)
    print("  Sai   = %d" % resolve_bad)

    print("\n[FAKE PROLOGUE identification]")
    print("  Match template  = %d" % prologue_ok)
    print("  Khong match      = %d" % prologue_bad)

    print("\n[RUNTIME] tong %.3fs / %d files" % (t_total, n_total))

    print("\n" + sep)
    print("[KET LUAN]")
    if fp == 0 and fn_ == 0 and resolve_bad == 0 and prologue_bad == 0:
        print("  PERFECT: wrapper P=R=100%%, real_entry 100%% dung GT, "
              "fake prologue 100%% match.")
    else:
        print("  Can review: FP=%d FN=%d resolve_bad=%d prologue_bad=%d"
              % (fp, fn_, resolve_bad, prologue_bad))
    print(sep)


# ============ VALIDATE (1 file vs ground truth) ============

def validate_file(so_path, func_name, gt_path):
    """So ket qua analyze() cua 1 file voi ground truth cho 1 ham."""
    with open(gt_path) as f:
        gt_doc = json.load(f)
    gt_map = {g["function"]: g for g in gt_doc.get("ground_truth", [])}
    g = gt_map.get(func_name)
    IMAGE_BASE = 0x00100000

    sep = "=" * 72
    print(sep)
    print("[validate] %s  func=%s" % (so_path, func_name))
    print(sep)

    with open_so(so_path) as flat:
        program = flat.getCurrentProgram()
        res = analyze(flat, program)
        target = None
        for w in res["wrappers"]:
            if w["func_name"] == func_name:
                target = w
                break
        if target is None:
            print("  [!] khong tim thay wrapper cho %s (tim thay: %s)"
                  % (func_name, [w["func_name"] for w in res["wrappers"]]))
            return
        got_real = target["real_entry"].getOffset() - IMAGE_BASE \
            if target["real_entry"] else None
        got_clone = target["clone_addr"].getOffset() - IMAGE_BASE
        matched, actual = check_fake_prologue(flat, program, target["clone_addr"])

        print("  wrapper_addr : 0x%x (rel)" % (target["wrapper_addr"].getOffset() - IMAGE_BASE))
        print("  adr_reg      : %s" % target["adr_reg"])
        print("  clone_addr   : 0x%x (rel)" % got_clone)
        print("  prologue_size: 0x%x" % target["prologue_size"])
        print("  br_reg       : %s" % target["br_reg"])
        print("  real_entry   : 0x%x (rel)" % (got_real if got_real is not None else -1))
        print("  prologue match template: %s" % matched)

        if g:
            print("\n  --- ground truth ---")
            print("  clone_addr   : %s" % g["clone"]["address"])
            print("  real_entry   : %s" % g["real_entry"])
            print("  br_reg       : %s" % g["wrapper"].get("br_reg"))
            ok_clone = (got_clone == _norm_hex_addr(g["clone"]["address"]))
            ok_real = (got_real == _norm_hex_addr(g["real_entry"]))
            ok_br = (target["br_reg"] == g["wrapper"].get("br_reg"))
            print("\n  MATCH: clone=%s  real_entry=%s  br_reg=%s"
                  % (ok_clone, ok_real, ok_br))
        else:
            print("\n  (khong co ground truth cho %s)" % func_name)


# ============ SINGLE (annotate 1 file) ============

def single_file(so_path, entry=None):
    sep = "=" * 72
    print(sep)
    print("[deob_cfbreak] %s" % so_path)
    print(sep)
    with open_so(so_path) as flat:
        program = flat.getCurrentProgram()
        res = analyze(flat, program)
        print("\n[1] WRAPPERS tim thay: %d (resolved=%d, unresolved=%d)"
              % (res["n_wrappers"], res["n_resolved"], res["n_unresolved"]))
        for w in res["wrappers"]:
            re_s = ("0x%x" % w["real_entry"].getOffset()) \
                if w["real_entry"] else "UNRESOLVED(%s)" % w.get("unresolved")
            print("    %-20s wrapper=0x%x clone=0x%x prologue=0x%x br=%s -> real_entry=%s"
                  % (w["func_name"], w["wrapper_addr"].getOffset(),
                     w["clone_addr"].getOffset(), w["prologue_size"],
                     w["br_reg"], re_s))
        n = annotate_cfbreak(flat, program, res["wrappers"])
        print("\n[2] Annotated %d muc (plate comment + bookmark + mau)." % n)


# ============ MAIN ============

def main():
    import argparse
    p = argparse.ArgumentParser(description="O-MVLL ControlFlowBreaking deob-assist")
    sub = p.add_subparsers(dest="mode")

    s = sub.add_parser("single", help="Annotate 1 file")
    s.add_argument("so_file")
    s.add_argument("entry", nargs="?", default=None)

    v = sub.add_parser("validate", help="So 1 file voi ground truth")
    v.add_argument("so_file")
    v.add_argument("func")
    v.add_argument("--gt", default="bcf_ground_truth.json")

    e = sub.add_parser("eval", help="Harness eval toan corpus")
    e.add_argument("--dir", required=True)
    e.add_argument("--manifest", required=True)
    e.add_argument("--gt", default="bcf_ground_truth.json")

    args = p.parse_args()
    if args.mode == "single":
        single_file(args.so_file, args.entry)
    elif args.mode == "validate":
        validate_file(args.so_file, args.func, args.gt)
    elif args.mode == "eval":
        eval_cfbreak(args.dir, args.manifest, args.gt)
    else:
        p.print_help()


if __name__ == "__main__":
    main()
