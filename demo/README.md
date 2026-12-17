# Demo: giảm rối mã native Android bị làm rối bằng O-MVLL

Bộ launcher chạy bằng cách **bấm đúp** (macOS). Không cần nhớ lệnh.

## Cách chạy
- Bấm đúp `demo_menu.command` để có menu chọn công cụ, hoặc bấm đúp trực tiếp file `.command` trong từng thư mục.
- Khi được hỏi đường dẫn, kéo file vào cửa sổ Terminal rồi nhấn Enter. Bản clone không có sẵn thư mục mẫu mặc định `demo/samples/`. Có thể dùng file `.so` trong `corpus/build/` hoặc file `.c` trong `corpus/src/`.
- Dùng đuôi `.command` (không phải `.sh`) vì macOS chỉ mở Terminal tự động với `.command` khi bấm đúp.

## Các công cụ
| Thư mục | Việc làm | Đầu vào | Đầu ra |
|---|---|---|---|
| `0_kiem_tra_moi_truong` | kiểm tra Ghidra, Python, NDK, plugin, Rosetta | – | danh sách ✓/✗ |
| `1_detector_stringencoding_omvll` | có dấu vết O-MVLL StringEncoding không | file `.so` hoặc thư mục | DETECTED / SUSPECT / CLEAN + chỉ dấu I1–I3 |
| `2_detector_bcf_omvll` | có wrapper O-MVLL ControlFlowBreaking không | file `.so` hoặc thư mục | số wrapper, `real_entry` |
| `3_deobf_tool` | giảm rối (annotate, không patch) | file `.so` bị làm rối | project Ghidra (BEFORE/AFTER) + `report.txt` |
| `4_obf_tool` | làm rối bằng O-MVLL v1.9.1 | file `.c`, tên hàm, kỹ thuật | `.so` làm rối + `.so` sạch để so sánh |
| `5_danh_gia_so_lieu` | chạy lại số liệu trong báo cáo | corpus có đáp án chuẩn | recall/precision, CC… |
| `6_mo_ghidra` | mở Ghidra, copy sẵn đường dẫn project | – | – |
| `7_apk_trich_so` | trích `.so` ARM64 từ file APK, rồi quét detector | file `.apk` | các `.so` trong `output/apk_<tên>/` |

Kết quả và log nằm trong `output/` (log ở `output/logs/`).

## Lưu ý trung thực
- Công cụ giảm rối **không sửa file .so**; đầu ra là chú thích, nhãn, bookmark trong project Ghidra.
- Detector chỉ nhận diện **dấu vết kỹ thuật**, không cho biết **phiên bản** O-MVLL.
- Công cụ đúng với O-MVLL v1.9.1; trên v1.11.0 giải mã chuỗi chỉ đạt 1/9.
- Chưa có kiểm thử chạy hai bản `.so` trên Android để chứng minh cùng chức năng.
- Chưa thử với obfuscator khác (OLLVM, Hikari…).

## Nếu tải về từ GitHub
```
chmod +x demo/demo_menu.command demo/*/*.command
xattr -dr com.apple.quarantine demo      # bỏ cảnh báo Gatekeeper
```
Cần: Ghidra + PyGhidra (venv), NDK r29, plugin `omvll-ndk.dylib` v1.9.1, Rosetta (Apple Silicon).
Bản Windows (`.bat`) và script cài môi trường: để sau.
