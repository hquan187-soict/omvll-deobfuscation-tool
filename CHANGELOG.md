# Nhật ký thay đổi

Các thay đổi được ghi theo Keep a Changelog.

## [1.0.0] - 2026-12-20

### Đã thêm

- `obfuscate` biên dịch mã C thành thư viện Android arm64 với O-MVLL, cho phép chọn kỹ thuật và hàm đích.
- `detect` quét một hoặc nhiều thư viện để tìm StringEncoding, ControlFlowBreaking và ControlFlowFlattening.
- `deob` tìm thân hàm qua wrapper, khôi phục các chuyển trạng thái và giải chuỗi. Có thể xuất JSON và lưu project Ghidra với nhãn, chú thích và bookmark.
- `doctor` kiểm tra môi trường phân tích và bộ công cụ biên dịch.
- `detect` và `deob` chạy được trên Linux (đã kiểm thử trong container Ubuntu 24.04 arm64) và có hỗ trợ Windows (chưa kiểm thử trên máy Windows thật). CLI tự tìm Ghidra và kiểm tra phiên bản Java.
- Windows có launcher `odeob.bat` và `odeob.ps1`. Để chạy `obfuscate` trên Windows, dùng WSL.
- `docker/Dockerfile` tạo môi trường phân tích trên Ubuntu 24.04 cho amd64 và arm64.
- `scripts/package_release.sh` đóng gói ba bản ZIP từ HEAD cho macOS, Linux và Windows, kèm `SHA256SUMS`.
- `PcodeEmulator` hỗ trợ `NEON_ushl` để kiểm chứng và bổ sung chuỗi giải mã.
- `eval/run_eval.sh` chạy bộ đánh giá trên các thư viện trong `corpus/` và ghi log vào `results/runs/`.
- `eval/plot_cfg.py` vẽ CFG của thân hàm và đồ thị chuyển trạng thái đã khôi phục.
- [Mẫu validate_license](samples/) gồm mã C, bản sạch, bản làm rối và hai báo cáo để đối chiếu.
