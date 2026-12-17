# SPEC: O-MVLL ControlFlowFlattening (v1.9.1, arm64, NDK r29 -O2)

Cập nhật: 2026-12-17 (Tuần C). Trạng thái: **ĐÃ VERIFY trên binary 4 hàm** (`wC_dissect_*_fla.log`),
đối chiếu với `OMVLL-SOURCE-FINDINGS.md §5.3`.

## 1. Cấu trúc sinh ra (quan sát trên `libvending_fsm_fla.so`)

```
entry:      prologue; nạp ~15 hằng 32-bit vào thanh ghi (mov/movk); S = state0; b DISPATCHER
DISPATCHER: cây tìm kiếm nhị phân trên S:  cmp S,Wk ; b.le/b.gt  ...  cmp S,Wk ; b.eq CASE_i
            lá không khớp -> DEFAULT
CASE_i:     mã gốc của 1 basic block
            raw = hằng (hoặc csel raw_a, raw_b theo điều kiện gốc)
            S   = (raw ^ K1) + K2          ; ghi cả vào slot stack [x29-4]
            b DISPATCHER
DEFAULT:    ldr x1, <pc-8> ; blr x1 ; <byte rác>      (anti-IDA, không bao giờ chạy)
EXIT case:  epilogue ; ret
```

| Thành phần | Giá trị quan sát | Ghi chú |
|---|---|---|
| Biến trạng thái S | `w8` (vending, validate), `w7`/`w4` (classify), `w17` (sum_digits) | thanh ghi + bản sao trên stack |
| Mã hóa | `S = (raw ^ 0x72) + 0x58` ở **cả 4 hàm** | hàm tuyến tính cố định (source §5.3), K1 nằm trong một thanh ghi nạp ở entry |
| state0 | `0x7ae6462e` ở cả 4 hàm | seed tất định của O-MVLL; **tool KHÔNG hardcode** |
| Dispatcher | cây nhị phân `cmp/b.le/b.gt/b.eq` | không dùng jump table |
| Nhánh gốc | `csel` chọn giữa 2 hằng raw, hoặc `cbz`/`b.cond` tới các đoạn gán raw khác nhau | |
| DEFAULT | `ldr x1,<literal>; blr x1` + byte rác | Ghidra cảnh báo "bad instruction data", decompiler ra `halt_baddata()` |

## 2. Dấu vết để phát hiện
1. Có một khối với **in-degree lớn** (mọi case quay về), mở đầu bằng `cmp S,...`.
2. Vùng liền kề chỉ gồm `cmp S` / `b.cond` / `b` / `mov|movk imm`, tức cây so sánh trên **cùng một thanh ghi**.
3. Có khối DEFAULT dạng `ldr x?,<lit>; blr x?`, là **chữ ký riêng của O-MVLL**.

## 3. Ảnh hưởng tới Ghidra
- CFG phẳng: mọi case là con của dispatcher, nên logic gốc (if/loop) mất. CC: vending 6→20, classify 1→14,
  validate 11→21 (`wC_eval.log`).
- Decompiler vẫn in được, nhưng thành một vòng `goto` quanh `if (iVar2 < 0x40991e75)…`. Người đọc phải tự
  giải từng hằng mã hóa để biết case nào đi tới case nào.
- Research RQ1 cho rằng DefaultCase "chỉ phá IDA". Thực tế trên Ghidra 12.1.3 nó gây cảnh báo bad instruction
  và cắt luồng ở nhánh default, nhưng không làm hỏng các case còn lại.

## 4. Hướng deob (đã làm, `deob_cff.py`)
Const-prop **biến trạng thái** bằng bộ thực thi p-code trên miền {hằng, TOP}, tách path khi gặp điều kiện TOP.
Cách này không cần biết K1/K2: phép `eor/add` được thực thi như mọi lệnh khác, nên đổi hàm mã hóa vẫn chạy.
Kết quả là đồ thị case→case, được annotate bằng plate comment, label `cff_case_N`, bookmark. Không patch.
