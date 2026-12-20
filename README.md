# odeob: phát hiện và gỡ rối thư viện Android arm64

`odeob` là công cụ dòng lệnh phát hiện và gỡ rối file `.so` Android arm64 đã qua O-MVLL.
Công cụ chạy Ghidra ở chế độ headless qua PyGhidra, in kết quả ra Terminal và có thể
lưu chú thích vào project Ghidra. File `.so` đầu vào giữ nguyên.

## Bối cảnh

O-MVLL là công cụ làm rối mã native dựa trên LLVM. Nó biến đổi mã trong lúc biên dịch.
Ví dụ, khi mở mẫu có ControlFlowBreaking trong Ghidra, phần mã ở `validate_license`
chỉ tính địa chỉ rồi nhảy gián tiếp. Phần kiểm tra dữ liệu nằm ở một địa chỉ khác.

`odeob` xử lý ba kỹ thuật sau, kể cả khi chúng cùng xuất hiện trong một hàm.

| Kỹ thuật | O-MVLL thay đổi gì? | odeob khôi phục được gì? |
|---|---|---|
| StringEncoding (`str`) | Thay chuỗi gốc bằng dữ liệu mã hóa và đoạn lệnh giải mã khi cần dùng. | Nội dung chuỗi, vùng đệm trong `.bss` và vị trí gọi hàm dùng chuỗi. |
| ControlFlowBreaking (`bcf`) | Thay hàm gốc bằng một wrapper nhảy gián tiếp đến bản sao của thân hàm. | Địa chỉ bắt đầu mã thật và liên kết từ wrapper đến hàm đó. |
| ControlFlowFlattening (`fla`, CFF) | Đưa các nhánh về một khối điều phối (dispatcher) dựa vào biến trạng thái để chọn đoạn mã tiếp theo. | Ánh xạ trạng thái sang case, các cạnh giữa case và nhánh mặc định giả. |

## Demo

Có thể bấm đúp `demo/demo_menu.command` trên macOS hoặc chạy các lệnh ở phần
[Sử dụng](#sử-dụng). Bộ launcher có [hướng dẫn riêng](demo/README.md).
Khi launcher hỏi đường dẫn đến thư viện, kéo một file `.so` từ `corpus/build/` vào Terminal.

![Menu chọn công cụ](docs/images/demo_menu.png)

Menu của `demo/demo_menu.command` cho phép chọn công cụ và mở Ghidra.

![Kết quả quét nhiều thư viện](docs/images/detect.png)

`./odeob detect` liệt kê các kỹ thuật phát hiện được trên từng file trong `corpus/build/combo/*.so`.

![Kết quả gỡ rối một thư viện](docs/images/deob.png)

`./odeob deob` hiển thị địa chỉ mã thật, các case và chuỗi của một hàm có cả ba kỹ thuật.

![Hàm có CFF trước khi gỡ rối](docs/images/ghidra_before.png)

Đoạn decompile của Ghidra cho `FUN_001007e0` khi chưa chạy `odeob`. Các nhánh là chuỗi so sánh biến trạng thái `local_9c` với hằng số, còn đối số của `printf` chỉ là vùng nhớ chưa đặt tên `__unnamed_13`.

![Cùng hàm trong project đã chú thích](docs/images/ghidra_after.png)

Cùng đoạn đó, decompile từ project do `odeob` lưu. Hàm có plate comment chỉ về wrapper, vùng đệm chuỗi được đặt nhãn theo nội dung đã giải mã (`s_bad_prefix_`, `s_checksum_fail_`). Trong Listing còn có comment ở dispatcher, từng case và nhãn `cff_case_N`.

Đây là đoạn trích từ [log detect3](results/runs/20261217T035525Z_detect3.log).
Địa chỉ `00101378` là wrapper của `validate_license`. Muốn xem phần thân hàm, hãy đến `001007e0`.

```text
==============================================================================
build/combo/libvalidate_license__str_bcf_fla.so
  KET LUAN: O-MVLL: StringEncoding + ControlFlowBreaking + ControlFlowFlattening   (0.48s)
  [X] StringEncoding
        ham FUN_001007e0 (real code cua validate_license) @001007e0  dau hieu I1+I2+I3
  [X] ControlFlowBreaking
        wrapper validate_license @00101378 -> real code @001007e0
  [X] ControlFlowFlattening
        ham FUN_001007e0 (real code cua validate_license) dispatcher 0x1008f4 (4 ban sao), bien trang thai w8, state0 0xd29376d0
            29 case, 29 state, 40 chuyen trang thai, DefaultCase gia: co, CC khoi phuc 13
==============================================================================
```

## Cách hoạt động

```mermaid
flowchart TD
    A["detect · quét thư viện"] --> B["cfbreak · tìm thân hàm thật"]
    B --> C["strings · tìm dấu hiệu mã hóa chuỗi"]
    C --> D["cff · khôi phục máy trạng thái"]
    D --> E["Giải chuỗi tĩnh"]
    E --> F["PcodeEmulator · kiểm chứng và bổ sung chuỗi"]
    F --> G["Lưu project Ghidra có chú thích"]
    E -->|--no-emu| G
```

### Tìm thân hàm và nhận diện kỹ thuật

`tool/detect3.py` tìm wrapper trước. Với ControlFlowBreaking, địa chỉ đích đi qua stack
rồi mới được nạp vào thanh ghi cho lệnh `BR`. Ghidra có thể dừng phân tích ngay tại đó.
`deob_cfbreak.py` đọc cặp lệnh `ADR` và `ADD` để tính địa chỉ sau phần mở đầu giả.
Detector tạo hàm tại địa chỉ này để các bước sau quét được cả phần mã bị che.

Tiếp theo, detector tìm dấu hiệu giải mã chuỗi và tìm dispatcher của CFF.
Ví dụ, một hàm truyền địa chỉ trong `.bss` cho `strcmp` có thể đang dùng chuỗi vừa giải mã.
Detector kiểm tra thêm cách hàm dựng hằng bằng `movk` hoặc đọc, biến đổi và ghi dữ liệu bằng NEON.

### Khôi phục luồng điều khiển

P-code là dạng trung gian mà Ghidra dùng để biểu diễn tác dụng của lệnh máy.
`deob_cff.py` thực thi p-code trên miền `{hằng, TOP}`. Một giá trị là hằng khi xác định
được chính xác, còn `TOP` nghĩa là chưa biết. Nếu điều kiện rẽ nhánh chưa biết, bộ phân tích
xét cả hai đường đi.

Mỗi lần quay lại dispatcher, bộ phân tích giữ những giá trị giống nhau trên các đường đi
và đưa các giá trị khác nhau về `TOP`. Nó lặp đến điểm bất động (fixpoint) hoặc chạm giới hạn
số vòng lặp. Từ trạng thái đầu và trạng thái cuối mỗi case, nó lập đồ thị chuyển tiếp.
Đường đi chưa xác định được đích sẽ được đánh dấu `unresolved`.

### Giải chuỗi và kiểm chứng

Bước tìm dấu hiệu chuỗi diễn ra trước CFF. Khi gỡ rối, `tool/deob_main.py` dùng kết quả
CFF trước khi giải chuỗi để biết trạng thái lúc vào từng case.

`deob_strings.py` đọc các lệnh dựng khóa, ghép các đoạn dữ liệu và lần theo luồng dữ liệu
trên p-code tĩnh để tìm vùng đệm đích. `PcodeEmulator` chạy lại đoạn giải mã, kiểm tra
dữ liệu ghi vào `.bss` và đối chiếu địa chỉ vùng đệm với đối số tại lệnh gọi hàm.
`tool/w10_emu_neon.py` bổ sung userop `NEON_ushl` để giả lập phép dịch bit theo từng phần tử vector.

Với CFF, emulator có thể bắt đầu ngay tại từng case. Với hàm không có CFF, nó lần lượt
đi từ đầu hàm đến các khối lệnh để tìm thêm chuỗi mà phân tích tĩnh bỏ sót.
Các bước gỡ rối ghi chú thích ngay khi có kết quả. `--project` giữ lại project để mở trong Ghidra.

Các ghi chép trong `docs/SPEC-*.md` mô tả mẫu lệnh và ví dụ trên binary cho
[ControlFlowBreaking](docs/SPEC-CONTROL-FLOW-BREAKING.md),
[StringEncoding](docs/SPEC-STRING-ENCRYPTION.md) và
[ControlFlowFlattening](docs/SPEC-CONTROL-FLOW-FLATTENING.md).

## Kết quả đánh giá

Tập đánh giá chính gồm 33 file `.so` sau khi loại các bản trùng SHA-256.
Các mẫu được tạo từ 6 hàm C, có bản sạch và các tổ hợp kỹ thuật.
Tập đối chứng còn có máy ảo bytecode và máy trạng thái viết tay để kiểm tra khả năng báo nhầm CFF.

| Phép đo | Kết quả |
|---|---|
| Phát hiện đúng tập kỹ thuật của từng file | 33/33 file, không báo nhầm ở cả ba kỹ thuật |
| Khôi phục chuỗi trên các mẫu có StringEncoding | 64/64 chuỗi chuẩn, precision 64/64 |
| Tìm đích nhảy của wrapper | 14/14 wrapper, 0 wrapper trên file không có BCF |
| Khôi phục dispatcher | 15/15 mẫu CFF, 0 dispatcher trên file không có CFF |
| Kiểm chứng đồ thị CFF bằng emulator | 196/196 trạng thái đúng case, 231/231 cạnh quan sát được có trong đồ thị |
| So với bản sạch trên 16 mẫu CFF, 40 đầu vào mỗi mẫu | 640/640 lần khớp giá trị trả về và đối số chuỗi khi gọi libc |

[Log đánh giá chính](results/runs/20261217T040229Z_eval_all.log) cho thấy phân tích tĩnh
khôi phục trọn vẹn 38/64 chuỗi. Khi bật emulator, con số này là 64/64.
[Bài kiểm chứng CFF](results/runs/20261217T040229Z_wC_eval.log) chạy riêng trên 16 mẫu
trước khi lọc trùng, nên số mẫu khác với bảng đánh giá chính.

### Chạy lại

Sau khi [cài đặt](#cài-đặt), chạy từ thư mục gốc. Các file `.so` đã có sẵn.

```bash
eval/run_eval.sh
```

Dự trù khoảng 15 phút tùy máy. Script dùng `venv/bin/python` và ghi log vào
`results/runs/<UTC>_<tên>.log` với các tên `w6_eval`, `w10_emu_neon`, `wC_eval`,
`eval_all` và `detect3`. Kết quả quét từng file nằm trong `results/runs/<UTC>_detect3.json`.

## Cài đặt

Để chạy `detect`, `deob` và các bài đánh giá, cần macOS, Ghidra 12.x, JDK 21 trở lên
và Python 3.10 trở lên. Cài JDK trước khi chạy Ghidra. Nếu dùng Homebrew, có thể cài
Ghidra bằng `brew install ghidra`.

Thay `<your-username>` bằng tên tài khoản GitHub chứa repo.

```bash
git clone https://github.com/<your-username>/odeob.git
cd odeob
python3 -m venv venv
venv/bin/python -m pip install -r requirements.txt
./odeob doctor
```

`doctor` kiểm tra cả bộ biên dịch. Nếu chỉ phân tích các file có sẵn, có thể bỏ qua
các dòng báo thiếu Clang NDK, plugin O-MVLL và thư viện Python đi kèm plugin.

| Biến môi trường | Giá trị mặc định hoặc cách chọn |
|---|---|
| `GHIDRA_INSTALL_DIR` | `/opt/homebrew/opt/ghidra/libexec`. Đổi nếu Ghidra được cài ở nơi khác. |
| `JAVA_HOME` | Launcher gọi `/usr/libexec/java_home` nếu chưa đặt biến này. |
| `ODEOB_PYTHON` | Đường dẫn đến trình thông dịch Python cho CLI, mặc định là `venv/bin/python` trong repo. |
| `ODEOB_NDK` | Thư mục Android NDK r29, mặc định là `~/Library/Android/android-ndk-r29`. |
| `ODEOB_OMVLL` | Thư mục chứa plugin và thư viện Python của O-MVLL, mặc định là `omvll/` ở gốc repo. |

Chỉ `obfuscate` cần thêm NDK r29 và O-MVLL 1.9.1. Trong thư mục O-MVLL phải có
`omvll-ndk.dylib` và `Python-3.10.7/Lib`. Trên Apple Silicon, bộ công cụ x86_64 cần Rosetta.
Nếu macOS chặn Clang nạp plugin, đọc [script ký lại](setup/sign_build.sh) trước khi dùng
vì script thay đổi chữ ký của cả Clang và plugin.

CLI tự truyền `OMVLL_CONFIG`, `OMVLL_PYTHONPATH`, `OMVLL_TECH` và `OMVLL_FUNCS` cho Clang.

## Sử dụng

Các lệnh dưới đây chạy từ thư mục gốc. Có thể thử trực tiếp `detect` và `deob`
với các mẫu trong `corpus/build/` mà không cần biên dịch lại.

### Biên dịch một mẫu có làm rối

```bash
./odeob obfuscate corpus/src_unseen/unlock_pin.c -o /tmp/libunlock.so \
  --str --bcf --fla --funcs unlock_pin
```

Lệnh nhận một hoặc nhiều file C. Cần chỉ định `-o` (hoặc `--output`) và chọn ít nhất một
trong các cờ `--str`, `--bcf`, `--fla`. Dùng `--funcs f1,f2` để giới hạn theo tên hàm.
Nếu bỏ qua, cấu hình áp dụng cho mọi hàm. Mặc định là `--opt=-O2` và `--target aarch64-linux-android24`.

### Quét nhiều file

```bash
./odeob detect corpus/build/combo/*.so --json /tmp/detect.json
```

`detect` nhận một hoặc nhiều đường dẫn file. Shell mở rộng `*.so` trước khi gọi công cụ.
`--json` lưu danh sách báo cáo, mỗi phần tử có tên file, SHA-256 và kết quả từng kỹ thuật.

### Gỡ rối một file

```bash
./odeob deob corpus/build/combo/libvalidate_license__str_bcf_fla.so \
  --entry validate_license --project /tmp/validate_ghidra --json /tmp/deob.json
```

Mở `/tmp/validate_ghidra/deob.gpr` trong Ghidra rồi mở thư viện vừa phân tích.
Tìm `cff_case_` trong Symbol Tree để đi đến từng case hoặc xem chú thích cạnh lệnh gọi hàm.

- `--entry` chọn hàm theo tên cho bước xử lý CFF và chuỗi. Bỏ cờ này để dùng các hàm detector tìm được.
- `--no-emu` tắt emulator để xem riêng kết quả phân tích tĩnh.
- `--json` ghi báo cáo gồm kết quả phát hiện, thông tin CFF và các chuỗi khôi phục được.
- `--project` giữ lại project. Nếu bỏ qua, công cụ dùng project tạm rồi xóa khi chạy xong.

Nên dùng thư mục project mới nếu muốn giữ các chỉnh sửa thủ công.
Khi chạy lại với cùng project và tên file, công cụ thay bản đã nhập trong Ghidra.

## Cấu trúc thư mục

```text
odeob                       Launcher Bash cho CLI
requirements.txt            Các gói Python và phiên bản
tool/                       Mã nguồn phân tích
├── cli.py                  Đọc tham số và chạy lệnh
├── detect3.py              Quét ba kỹ thuật
├── detect_omvll.py         Nhận diện StringEncoding
├── deob_main.py            Điều phối các bước gỡ rối
├── deob_cfbreak.py         Tìm wrapper và đích nhảy
├── deob_strings.py         Giải chuỗi và tìm vùng đệm
├── deob_cff.py             Dựng đồ thị chuyển trạng thái
├── w10_emu_neon.py         Giả lập p-code với userop NEON
├── cc_eval.py              Đếm khối và đo độ phức tạp luồng điều khiển
└── omvll_generic_config.py Cấu hình plugin cho lệnh obfuscate
corpus/                     Mã nguồn và thư viện mẫu
├── src/                    Các hàm C dùng để đánh giá
├── src_hardneg/            Mẫu đối chứng có cấu trúc giống CFF
├── src_unseen/             Mẫu thử ngoài tập đánh giá
├── configs/                Cấu hình O-MVLL theo hàm
├── build/                  Thư viện sạch và thư viện đã làm rối
│   └── combo/              21 mẫu phối hợp các kỹ thuật
├── manifest.json           Thông tin mẫu và chuỗi chuẩn
└── bcf_ground_truth.json   Địa chỉ chuẩn để đối chiếu BCF
eval/                       Các phép đo và kiểm chứng
├── run_eval.sh             Chạy lần lượt các bài đánh giá
├── eval_all.py             Đánh giá trên các file khác nhau theo SHA-256
├── w6_eval.py              Đối chiếu chuỗi với dữ liệu chuẩn
└── wC_eval.py              Kiểm chứng đồ thị CFF bằng đầu vào cụ thể
results/                    Kết quả đã lưu
├── runs/                   Log và báo cáo JSON theo thời gian UTC
└── freeze.json             SHA-256 tại thời điểm đánh giá
demo/                       Menu và các launcher cho macOS
docs/                       Đặc tả từng kỹ thuật trong các file SPEC-*.md
setup/                      Script và cấu hình ký trên macOS
```

## Giới hạn hiện tại

- Phạm vi đã kiểm thử là macOS, thư viện Android arm64, O-MVLL 1.9.1, NDK r29 và `-O2`.
- Detector nhận diện dấu hiệu của ba kỹ thuật trên, không xác định phiên bản O-MVLL.
- Tập mẫu nhỏ. Kết quả trên các hàm C này chưa cho biết độ chính xác trên thư viện lớn.
- Kiểm chứng động chạy trong emulator, chưa đối chiếu trên thiết bị Android.
- Chú thích giúp đọc mã trong Ghidra. Công cụ không vá binary hay dựng lại mã nguồn C ban đầu.

## Tham khảo

- [O-MVLL](https://github.com/open-obfuscator/o-mvll)
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra)
