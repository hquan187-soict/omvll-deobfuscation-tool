# Mẫu validate_license

Trong [validate_license/](validate_license/) có năm file để so sánh cùng một hàm trên Android arm64.

| File | Nội dung |
|---|---|
| [validate_license.c](validate_license/validate_license.c) | Mã C kiểm tra tiền tố, độ dài, chuỗi nhà cung cấp và tổng kiểm tra. |
| [libvalidate_license_clean.so](validate_license/libvalidate_license_clean.so) | Bản sạch để đối chiếu. |
| [libvalidate_license__str_bcf_fla.so](validate_license/libvalidate_license__str_bcf_fla.so) | Bản có StringEncoding, ControlFlowBreaking và ControlFlowFlattening. |
| [deob_report.txt](validate_license/deob_report.txt) | Đầu ra của lệnh `deob`, gồm từng case và các case kế tiếp. |
| [deob.json](validate_license/deob.json) | Kết quả phát hiện, số case và cạnh, các chuỗi cùng địa chỉ vùng đệm. |

Sau khi [cài đặt](../README.md#cài-đặt), chạy từ gốc repo. Lệnh bên dưới ghi báo cáo mới vào `/tmp` để so sánh với bản có sẵn.

```bash
./odeob detect samples/validate_license/*.so
./odeob deob samples/validate_license/libvalidate_license__str_bcf_fla.so \
  --entry validate_license --json /tmp/deob.json
```
