# odeob

`odeob` là công cụ dòng lệnh phát hiện và gỡ rối thư viện Android arm64 (`.so`) đã qua O-MVLL.

![Platform macOS | Linux | Windows](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-333333)
![Arch arm64](https://img.shields.io/badge/arch-arm64-345d87)
![Ghidra 12](https://img.shields.io/badge/Ghidra-12-a63232)
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab)
![O-MVLL 1.9.1](https://img.shields.io/badge/O--MVLL-1.9.1-536797)

| Flattened (O-MVLL CFF) | Recovered (odeob) |
|:---:|:---:|
| [<img src="images/validate_license_obfuscated.png" width="450" alt="CFG gồm 81 block, các block chứa dispatcher có màu vàng">](images/validate_license_obfuscated.png) | [<img src="images/validate_license_recovered.png" width="450" alt="29 case và 40 cạnh, bắt đầu ở case_22 và trả về ở case_28">](images/validate_license_recovered.png) |

Hai ảnh lấy từ thân hàm `validate_license` trong [samples/validate_license/libvalidate_license__str_bcf_fla.so](samples/validate_license/libvalidate_license__str_bcf_fla.so).

## Giới thiệu

Trong mẫu trên, Ghidra chỉ thấy một lệnh nhảy gián tiếp ở cuối hàm `validate_license`.
Phần kiểm tra dữ liệu nằm trong một hàm khác, nơi nhiều nhánh cùng quay về khối điều phối (dispatcher).
`odeob` dùng PyGhidra để tìm thân hàm, nối lại các nhánh và giải chuỗi ngay cả khi cả ba kỹ thuật cùng xuất hiện.
Công cụ in kết quả ra Terminal và có thể lưu chú thích vào project Ghidra mà vẫn giữ nguyên file đầu vào.

| Kỹ thuật | O-MVLL thay đổi gì? | odeob khôi phục được gì? |
|---|---|---|
| StringEncoding (`str`) | Thay chuỗi gốc bằng dữ liệu mã hóa và đoạn lệnh giải mã khi cần dùng. | Nội dung chuỗi, vùng đệm trong `.bss` và vị trí gọi hàm dùng chuỗi. |
| ControlFlowBreaking (`bcf`) | Thay hàm gốc bằng một wrapper nhảy gián tiếp đến bản sao của thân hàm. | Địa chỉ bắt đầu mã thật và liên kết từ wrapper đến hàm đó. |
| ControlFlowFlattening (`fla`, CFF) | Đưa các nhánh về một khối điều phối (dispatcher) dựa vào biến trạng thái để chọn đoạn mã tiếp theo. | Ánh xạ trạng thái sang case, các cạnh giữa case và nhánh mặc định giả. |

## Tải bản phát hành

Trên trang [Releases](https://github.com/hquan187-soict/omvll-deobfuscation-tool/releases), chọn file theo hệ điều hành rồi giải nén.
Mỗi bản có thư mục gốc `odeob-<version>/`. Dùng `SHA256SUMS` trong cùng bản phát hành để đối chiếu mã SHA-256.

| File | Launcher |
|---|---|
| `odeob-<version>-macos.zip` | `./odeob` và các file `.command` trong `demo/` |
| `odeob-<version>-linux.zip` | `./odeob` |
| `odeob-<version>-windows.zip` | `.\odeob.ps1` hoặc `.\odeob.bat` |

## Cài đặt

`detect` và `deob` cần Python 3.10 trở lên, Ghidra 12.x và JDK 21 trở lên.
Chạy các lệnh trong thư mục gốc sau khi giải nén hoặc clone repo:

```bash
git clone https://github.com/hquan187-soict/omvll-deobfuscation-tool.git
cd omvll-deobfuscation-tool
```

Nếu chỉ phân tích file có sẵn, có thể bỏ qua các dòng báo thiếu NDK và O-MVLL trong `doctor`.
Graphviz chỉ cần khi vẽ CFG bằng `eval/plot_cfg.py`.

### macOS

Cài bằng Homebrew. Nếu đã có JDK phù hợp, có thể giữ nguyên `JAVA_HOME`.

```bash
brew install openjdk@21 ghidra python@3.12
export JAVA_HOME="$(brew --prefix openjdk@21)/libexec/openjdk.jdk/Contents/Home"
python3.12 -m venv venv
venv/bin/python -m pip install -r requirements.txt
chmod +x odeob
./odeob doctor
```

### Linux

Ví dụ cho Ubuntu 24.04 x86_64. Giải nén Ghidra vào thư mục cá nhân để CLI tự tìm.
Trên Linux arm64, nếu thiếu decompiler native, xem [Chạy bằng Docker](#chạy-bằng-docker).

```bash
sudo apt-get update
sudo apt-get install -y openjdk-21-jdk-headless python3-venv curl unzip
curl -fL https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.3_build/ghidra_12.1.3_PUBLIC_20260817.zip -o ghidra.zip
unzip -q ghidra.zip -d "$HOME"
python3 -m venv venv
venv/bin/python -m pip install -r requirements.txt
chmod +x odeob
./odeob doctor
```

### Windows

Trong PowerShell, cài JDK và Python nếu máy chưa có.

```powershell
winget install Microsoft.OpenJDK.21
winget install Python.Python.3.12
```

Mở lại PowerShell tại thư mục gốc để nhận `PATH` mới.

```powershell
$url = 'https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.3_build/ghidra_12.1.3_PUBLIC_20260817.zip'
Invoke-WebRequest -Uri $url -OutFile ghidra.zip
Expand-Archive -Path ghidra.zip -DestinationPath $HOME
py -3.12 -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\odeob.ps1 doctor
.\odeob.ps1 detect .\samples\validate_license\libvalidate_license__str_bcf_fla.so
.\odeob.ps1 deob .\samples\validate_license\libvalidate_license__str_bcf_fla.so --entry validate_license --json deob.json
```

Nếu PowerShell chặn script, dùng `.\odeob.bat doctor` và thay `.\odeob.ps1` bằng `.\odeob.bat` trong các lệnh trên.
Trên Windows, truyền từng tên file cho `detect`. Launcher Bash lọc các dòng `INFO`, `WARN` và `[open_so]` trên stderr.
Hai launcher Windows giữ nguyên log Ghidra.
Bản Windows chưa được kiểm thử trên máy Windows thật. `obfuscate` không chạy được trên Windows vì O-MVLL không có bản cho Windows, dùng WSL nếu cần.

## Cấu hình môi trường

| Biến | Giá trị mặc định hoặc cách chọn |
|---|---|
| `GHIDRA_INSTALL_DIR` | Thư mục chứa `Ghidra/application.properties`. Nếu chưa đặt, CLI tìm theo thứ tự bên dưới. |
| `JAVA_HOME` | Thư mục JDK. Trên macOS, CLI thử `/usr/libexec/java_home` nếu chưa đặt. Khi không có `JAVA_HOME`, `doctor` tìm `java` trong `PATH`. |
| `ODEOB_PYTHON` | Đường dẫn Python cho launcher. Mặc định là `venv/bin/python` hoặc `venv\Scripts\python.exe` trên Windows. |
| `ODEOB_NDK` | Thư mục NDK r29. Trên macOS dùng `~/Library/Android/android-ndk-r29`, Linux tìm `~/Android/Sdk/ndk/29.*` rồi `~/android-ndk-r29`, Windows tìm `%LOCALAPPDATA%\Android\Sdk\ndk\29.*`. |
| `ODEOB_OMVLL` | Thư mục chứa plugin và `Python-3.10.7/Lib`, mặc định là `omvll/` ở gốc repo. |
| `ODEOB_OMVLL_PLUGIN` | Đường dẫn đầy đủ đến file plugin. Mặc định dùng `omvll-ndk.dylib` trên macOS hoặc `omvll-ndk.so` trên Linux trong thư mục O-MVLL. |

CLI tìm Ghidra theo thứ tự sau. Với mỗi mẫu `ghidra*`, CLI chọn phiên bản mới nhất có `Ghidra/application.properties`.

- macOS tìm `/opt/homebrew/opt/ghidra/libexec` rồi `/usr/local/opt/ghidra/libexec`.
- Linux tìm `/opt/ghidra`, `/usr/share/ghidra` rồi `~/ghidra*`.
- Windows tìm `C:\ghidra*` rồi `%USERPROFILE%\ghidra*`.

Chỉ `obfuscate` cần NDK r29 và O-MVLL 1.9.1. Trên Windows, dùng WSL và cài bộ công cụ Linux trong WSL.
Trên Apple Silicon, bộ công cụ x86_64 cần Rosetta.
Nếu macOS chặn Clang nạp plugin, đọc [script ký lại](setup/sign_build.sh) trước khi dùng
vì script thay đổi chữ ký của cả Clang và plugin.
CLI tự truyền `OMVLL_CONFIG`, `OMVLL_PYTHONPATH`, `OMVLL_TECH` và `OMVLL_FUNCS` cho Clang.

## Chạy bằng Docker

Từ bản clone hoặc gói Linux có cả `docker/Dockerfile` và `odeob`, chạy trong Bash.
Image dùng Ubuntu 24.04 và Ghidra 12.1.3. Trên arm64, bước build biên dịch decompiler nếu bản tải về thiếu file này.

```bash
docker build -f docker/Dockerfile -t odeob .
docker run --rm odeob detect samples/validate_license/libvalidate_license__str_bcf_fla.so
mkdir -p output
docker run --rm -v "$PWD/samples:/samples:ro" -v "$PWD/output:/out" odeob \
  deob /samples/validate_license/libvalidate_license__str_bcf_fla.so \
  --entry validate_license --json /out/deob.json
```

Thư mục `samples/` được gắn ở chế độ chỉ đọc. Báo cáo nằm ở `output/deob.json` trên máy chủ.

## Sử dụng

Kết quả của `./odeob -h` khi chạy từ thư mục gốc.

```text
usage: odeob [-h] {obfuscate,detect,deob,doctor} ...

Lam roi (O-MVLL), phat hien va go roi native Android arm64 .so

positional arguments:
  {obfuscate,detect,deob,doctor}
    obfuscate           bien dich C -> .so arm64 co lam roi O-MVLL
    detect              quet 1 hay nhieu .so, bao ky thuat O-MVLL nao, o dau
    deob                go roi + annotate 1 .so
    doctor              kiem tra moi truong

options:
  -h, --help            show this help message and exit
```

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

1. **Tìm thân hàm.** `detect3.py` dùng `deob_cfbreak.py` để tính đích nhảy từ cặp lệnh `ADR` và `ADD`.
   Ghidra tạo hàm tại địa chỉ này trước khi quét dấu hiệu mã hóa chuỗi và CFF.
2. **Nối các case.** `deob_cff.py` thực thi p-code với giá trị hằng hoặc `TOP` (chưa biết).
   Khi chưa biết điều kiện rẽ nhánh, bộ phân tích xét cả hai đường đi và giữ các giá trị chung khi về dispatcher.
   Quá trình lặp đến điểm bất động hoặc giới hạn số vòng. Đường chưa rõ đích được đánh dấu `unresolved`.
3. **Giải chuỗi.** `deob_strings.py` ghép dữ liệu và tìm vùng đệm đích bằng phân tích tĩnh.
   `PcodeEmulator` kiểm tra dữ liệu ghi vào `.bss` và đối số tại lệnh gọi hàm.
   Với CFF, emulator có thể bắt đầu ở từng case. `w10_emu_neon.py` bổ sung phép dịch bit vector `NEON_ushl`.

Xem đặc tả [ControlFlowBreaking](docs/SPEC-CONTROL-FLOW-BREAKING.md),
[StringEncoding](docs/SPEC-STRING-ENCRYPTION.md) và [ControlFlowFlattening](docs/SPEC-CONTROL-FLOW-FLATTENING.md).

## Cấu trúc thư mục

```text
odeob                 Launcher Bash cho macOS và Linux
odeob.bat             Launcher Command Prompt cho Windows
odeob.ps1             Launcher PowerShell cho Windows
docker/               Dockerfile cho Linux arm64 và amd64
scripts/              package_release.sh tạo ba gói ZIP từ HEAD và SHA256SUMS
requirements.txt      Các gói Python và phiên bản
CHANGELOG.md          Thay đổi theo phiên bản
images/               CFG và ảnh minh họa trong README
samples/              Mã C, cặp thư viện và báo cáo validate_license
tool/                 CLI, detector, các bước gỡ rối và emulator
corpus/               Mã nguồn, cấu hình, thư viện và dữ liệu chuẩn
eval/                 Các phép đo và kiểm chứng
├── plot_cfg.py       Vẽ CFG và đồ thị chuyển trạng thái
├── run_eval.sh       Chạy bộ đánh giá
├── eval_all.py       Đánh giá sau khi lọc trùng theo SHA-256
├── w6_eval.py        Đối chiếu chuỗi với dữ liệu chuẩn
└── wC_eval.py        Kiểm chứng CFF bằng đầu vào cụ thể
results/              Log và báo cáo đã lưu
demo/                 Menu và các launcher cho macOS
docs/                 Đặc tả từng kỹ thuật trong các file SPEC-*.md
setup/                Script và cấu hình ký trên macOS
```
