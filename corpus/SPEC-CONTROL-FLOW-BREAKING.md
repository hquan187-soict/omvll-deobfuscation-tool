# SPEC — O-MVLL ControlFlowBreaking (kết quả Tuần 7', đầu vào deob Module 2)
Cập nhật: 2026-11-24 (D7'). Trạng thái: ĐÃ VERIFY trên 3 mẫu BCF (classify_number,
sum_digits_checksum, validate_license) bằng disassembly + cfg_diff.py ground truth.

> Obfuscator: **O-MVLL v1.9.1** (Build38, Apache-2.0), default config
> `break_control_flow(module, func) → BreakControlFlowOpt(True)`
> Target: arm64-v8a (aarch64-linux-android24), -O2, single-function .so

## 1. Tổng quan kỹ thuật

ControlFlowBreaking (BCF) của O-MVLL v1.9.1 default config thực hiện **CloneFunction +
Stack-based indirection**. KHÔNG dùng MBA (Mixed Boolean-Arithmetic), OpaqueConstants, hay
Opaque Predicate trong cấu hình mặc định — đơn giản hơn so với phân tích source code gợi ý.

**Luồng biến đổi (đã xác nhận từ binary):**
1. Clone toàn bộ hàm → tạo symbol local `<func>.N` (N không cố định: `.1` hoặc `.7`)
2. Chèn **fake prologue** (8 word hardcoded) vào đầu clone
3. Biến hàm gốc thành **wrapper** 8 instruction (stack indirection → nhảy qua fake prologue)
4. Caller gọi wrapper (symbol global) → wrapper tính real entry → `BR` đến code thật

**Kết quả:**
- Ghidra KHÔNG follow được `BR x?` vì target tính qua stack → mất toàn bộ CFG
- Decompiler trả về empty hoặc `*(code *)local_8` → vô nghĩa với analyst

## 2. Cấu trúc binary (đã verify byte-exact)

### 2a. Wrapper (hàm gốc bị thay thế)
Kích thước: **32 bytes** (8 instruction), cố định cho mọi hàm.
Symbol: global (`STB_GLOBAL`), giữ nguyên tên gốc.

```
Offset  Encoding    Instruction               Chức năng
------  ----------  ------------------------  ----------------------
+0x00   D503201F    NOP                       padding / alignment
+0x04   10xxxxxx    ADR x8, <clone>           load clone address
+0x08   F81F0FE8    STR x8, [sp, #-16]!       push clone_addr lên stack
+0x0C   910081xx    ADD x8, x8, #0x20         x8 = clone + 0x20 = real entry
+0x10   F90007E8    STR x8, [sp, #8]          ghi real entry lên stack[8]
+0x14   F94007Ex    LDR x?, [sp, #8]          load real entry vào register
+0x18   910043FF    ADD sp, sp, #0x10         restore stack
+0x1C   D61F00x0    BR x?                     nhảy đến real entry
```

**Biến thể quan sát được:**
- Register cho LDR/BR: x1 (classify_number, validate_license) hoặc x2 (sum_digits_checksum)
- ADR immediate: thay đổi theo khoảng cách wrapper → clone (PC-relative)
- Phần còn lại: BYTE-IDENTICAL qua mọi hàm

**Cơ chế stack indirection (vì sao Ghidra thua):**
1. Wrapper push `clone_addr` lên stack slot [sp]
2. Tính `real_entry = clone_addr + 0x20`, ghi vào stack slot [sp+8]
3. Load `real_entry` từ stack vào register → `BR register`
4. Ghidra không constant-propagate qua push/load stack → target của BR = unknown → CFG đứt

### 2b. Clone (bản sao hàm + fake prologue)
Symbol: local (`STB_LOCAL`), tên `<func>.N` (N do LLVM nội bộ đánh).
Kích thước: `fake_prologue + real_code`.

```
+-----------------------------------------------------+
|  Clone layout (ví dụ classify_number.1, 88 B)        |
+-----------------------------------------------------+
|  0x5b8: Fake prologue (32 B = 8 word)                | <-- KHÔNG BAO GIỜ thực thi
|  0x5d8: Real code (56 B = 14 instruction)            | <-- code thật, wrapper nhảy vào đây
+-----------------------------------------------------+
```

### 2c. Fake prologue — HARDCODED TEMPLATE (signature)
**Cùng 8 word cho TẤT CẢ hàm trong corpus** (đã verify 3/3):

```
Word 0: 0x10000010    (ADR x16, ...)
Word 1: 0xF9400C20    (LDR x0, [x1, #0x18])
Word 2: 0x58000041    (LDR x1, <literal>)
Word 3: 0xD63F0220    (BLR x17)
Word 4: 0x58000041    (LDR x1, <literal>)
Word 5: 0xD63F0660    (BLR x19)
Word 6: 0xA2F2FFF1    (invalid / junk)
Word 7: 0xC2E2FFF8    (invalid / junk)
```

Hex liên tục: `10000010 f9400c20 58000041 d63f0220 58000041 d63f0660 a2f2fff1 c2e2fff8`

**Đặc điểm:**
- 6 word đầu decode thành instruction hợp lệ nhưng VÔ NGHĨA (không liên kết logic)
- 2 word cuối KHÔNG decode được (invalid opcode) → nếu Ghidra disassemble linear từ
  đầu clone, sẽ crash/stop tại word 6-7 → KHÔNG thấy real code phía sau
- Chính vì hardcoded nên đây là **detection signature cực mạnh** (match 32 byte = khẳng định BCF)

## 3. So sánh code thật vs clean (cfg_diff.py ground truth)

### 3a. Hàm đơn giản (<=56 B): byte-identical
classify_number (56 B = 14 insn): **100% byte match** với clean
sum_digits_checksum (56 B = 14 insn): **100% byte match** với clean

Lý do: hàm nhỏ, không có PC-relative data reference, không gọi PLT. LLVM backend
compile clone IR ra đúng instruction sequence như clean.

### 3b. Hàm phức tạp (472 B): 9 instruction diff
validate_license (472 B = 118 insn): **109/118 instruction match** (92.4%)

| Loại diff           | Số insn | Nguyên nhân                                              |
|---------------------|---------|----------------------------------------------------------|
| BL offset shift     | 4       | Clone xa PLT hơn clean đúng +32 B = prologue_size        |
| ADR fixup           | 1       | PC-relative ref đến .rodata dịch tương ứng               |
| Backend re-optimize | 4       | LLVM backend chọn register/instruction khác (cùng semantics) |

**Chi tiết BL offset shift:**
- Mọi BL (branch-with-link = gọi hàm) đều dịch +8 word = +32 bytes
- Đúng = `prologue_size / 4` → deterministic, có thể tính ngược

**Chi tiết backend re-optimization:**
- Insn #91-94: SUB↔ADD swap, register x19↔x20 swap, downstream register cascade
- Xảy ra vì CloneFunction clone ở mức LLVM IR → backend compile lại clone ĐỘC LẬP
- Hàm càng lớn, register allocator càng có nhiều lựa chọn tương đương

**Hệ quả cho deobfuscation:** Không ảnh hưởng. Deob chỉ cần tìm wrapper → xác định
clone → skip prologue → trỏ Ghidra vào real entry. Byte khác hay giống không quan trọng.

## 4. Dấu vết detection (đã implement trong detect_omvll.py)

### 4a. Function-level indicators

| ID | Indicator                       | Mô tả                                            |
|----|--------------------------------|---------------------------------------------------|
| I1 | wrapper_pattern                | 8-insn pattern: NOP, ADR, STR, ADD #imm, ...     |
| I2 | wrapper_size_32                | Symbol size = 32 bytes (chính xác cho wrapper)    |
| I3 | stack_indirection              | STR+LDR qua stack → BR (Ghidra không resolve)    |
| S1 | symbol_clone_suffix            | Có local symbol `<func>.N` (N = số)               |

### 4b. Detection rule
```
function_level:  detected = I3 AND (I1 OR I2)
file_level:      detected = S1 OR any(function_detected)
```

### 4c. Kết quả detector trên corpus (12 file)
- Precision: **100%** (0 false positive)
- Recall: **100%** (0 false negative)
- F1: **1.000**

## 5. Overhead cố định

| Thành phần           | Bytes | Ghi chú                                |
|----------------------|-------|-----------------------------------------|
| Wrapper code         | 32    | 8 instruction, thay thế hàm gốc        |
| Fake prologue        | 32    | 8 word hardcoded template               |
| ELF metadata         | 104   | Symbol entry, relocation, alignment     |
| **Tổng per-function**| **168** | **Constant, không phụ thuộc kích thước hàm** |

Đã verify: file_delta = +168 bytes cho cả 3 hàm (56 B và 472 B).

## 6. Nơi Ghidra thất bại (tại sao cần deob script)

1. **BR target unknown:** Ghidra không constant-propagate `ADR + ADD + push/load stack →
   BR`. Decompiler output = `*(code *)local_8` hoặc rỗng.

2. **Clone bị mis-disassemble:** Ghidra disassemble linear từ đầu clone → gặp fake
   prologue word 6-7 (invalid opcode) → dừng hoặc sai alignment → KHÔNG thấy real code.

3. **XREF đứt:** Vì BR target unknown, Ghidra không tạo cross-reference từ wrapper sang
   clone → analyst không biết code thật ở đâu.

4. **Symbol confusion:** Clone là local symbol (không hiện trong Exports) → analyst phải
   vào Symbol Table filter local mới thấy, và ngay cả khi thấy cũng không biết đó là clone
   của hàm nào.

## 7. Hướng deobfuscation Module 2 (đầu vào cho Ghidra script)

**Chiến lược: ANNOTATE, KHÔNG PATCH**

Bước 1 — Detect: `detect_omvll.py` xác định wrapper functions (đã xong, 100% F1)

Bước 2 — Resolve: Với mỗi wrapper detected:
  a. Decode `ADR x8, <clone>` → tính clone address
  b. Decode `ADD x8, x8, #<prologue_size>` → tính real_entry = clone + prologue_size
  c. Set Ghidra function entry tại real_entry (hoặc tạo function mới)
  d. Override reference: wrapper → real_entry

Bước 3 — Annotate:
  a. Comment wrapper: `"[DEOB] BCF wrapper → real code at 0x<real_entry>"`
  b. Comment clone fake prologue: `"[DEOB] fake prologue (32 B), skip to 0x<real_entry>"`
  c. Rename clone function nếu Ghidra tạo: `"<func>_real"`
  d. Tạo bookmark/tag cho analyst review

**Input cần thiết:**
- `manifest.json` → danh sách hàm cần check (tránh CRT glue)
- `detect_omvll.py` output → danh sách wrapper confirmed

## 8. So sánh với source code (O-MVLL v1.9.1)

| Capability trong source  | Có trong default output? | Ghi chú                      |
|--------------------------|--------------------------|-------------------------------|
| CloneFunction            | Có                       | Core mechanism                |
| Fake prologue (junk)     | Có                       | Hardcoded 8 word              |
| Stack indirection        | Có                       | ADR + ADD + STR/LDR → BR     |
| MBA (MixedBooleanArith)  | Không                    | Cần config riêng              |
| OpaqueConstants          | Không                    | Cần config riêng              |
| Opaque Predicate         | Không                    | Không có trong O-MVLL BCF     |

**Bài học D7:** Luôn trace từ binary thực tế, không assume từ source code. Source có nhiều
feature nhưng default config chỉ dùng subset đơn giản nhất.

## 9. Bằng chứng đính kèm

- `corpus/bcf_ground_truth.json` — full ground truth 3 hàm (cfg_diff.py output)
- `corpus/ghidra_scripts/cfg_diff.py` — ground truth extractor script
- `corpus/ghidra_scripts/detect_omvll.py` — detector (100% F1)
- `corpus/build/lib*_bcf.so` — 3 binary BCF verified
- `corpus/configs/*_bcf.py` — 3 O-MVLL config files
- `corpus/build_bcf.sh` — build script
