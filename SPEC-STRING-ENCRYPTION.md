# SPEC — O-MVLL StringEncoding (ket qua Tuan 3, dau vao Tuan 4)
Cap nhat: 2026-10-31 (D3). Trang thai: DA VERIFY tren 3 mau (check_password,
log_event, validate_license), model XOR xac nhan 2 chieu (boc tu asm + reimpl offline).

## 1. Thuat toan (da chung minh byte-exact)
plain[i] = cipher[i] XOR key[i mod 8]
- key = 8 byte little-endian, dung bang chuoi: mov x,#imm16 ; movk x,#imm16,LSL#16/32/48
- key la KEY SCHEDULE TAT DINH cua O-MVLL (seed co dinh, gan theo thu tu chuoi).
  Bang khoa da thay (CHI de doi chieu, TOOL KHONG DUOC hardcode):
    0x2245bd5fbb686f69 , 0x7382d1e77ae6459b , 0x59d47572ecfc6739 , 0x78833635915bd1b5 , ...
- Boc khoa PHAI dong (tu mov/movk cua tung chuoi), KHONG hardcode.

## 2. Vong doi runtime
- use-time, decrypt-once (guard flag & 1), LAZY theo path (chi giai chuoi tren nhanh chay).
- plaintext KHONG ton tai tinh (.bss = UNINIT) -> phai emulate hoac reimplement.

## 3. "Vuon thu" bieu dien (QUYET DINH chon emulate)
3a. Sinh ma: NEON-128 (str q0, <=16B) | NEON-64 (str d0, ~8B) | scalar (eor w,#imm; strb).
    - scalar -> Ghidra TU constant-fold ra plaintext trong decompiler.
    - NEON   -> Ghidra KET (auVar^UNK / CONCAT), can tool.
3b. Luu ciphertext: blob .rodata 16B | blob 8B | halfword-pad (xx 00 xx 00) | immediate trong eor.
3c. Chuoi dai di NEON (chunk nhieu block) CHUA kiem chung trong corpus -> HAN CHE, ghi ro.

## 4. Dau vet de bat (detection)
- buffer .bss (UNINIT) duoc WRITE roi dung lam con tro chuoi cho strcmp/strncmp/strstr/printf.
- guard: ldrb w,[x,#off]; tbnz/tbz w,#0,<skip> (dau)  +  mov w,#1; strb w,[x,#off] (cuoi).
- key: cum mov/movk 4 lenh.  mix: eor v.16b/.8b (NEON) hoac eor w,w,#imm;strb (scalar).

## 5. Huong deob Tuan 4 (CHOT)
- LOI: EmulatorHelper. Voi moi "string slot": ep guard=0, dat PC dau doan giai ma,
  chay toi str cuoi, doc buffer .bss toi \0 -> plaintext.
- DOI CHUNG: reimplement XOR tren mau scalar de sanity-check.
- GHI TRA: EOL comment + defined string data tai buffer VA tai call-site. ANNOTATE, khong patch.
- SCOPE: theo entry_symbol trong manifest (tranh CRT glue).

## 6. Muc mo phai xu Tuan 4
1. Dinh vi ranh gioi stub tung chuoi (neo vao 'str [buffer]' -> lan nguoc toi 'ldrb guard'). <- nang nhat
2. Buffer + do dai (doc .bss toi \0).
3. Ep guard=0 truoc khi emulate.
4. Map buffer .bss <-> call-site de comment dung cho.
5. Migrate open_program -> open_project ngay dau Tuan 4.

## 7. Bang chung dinh kem (log da luu)
w3_step1_check_password.log · w3_step2_reimpl.log · w3_step3_log_event.log ·
w3_step3_validate_license.log · w3_step3_verify.log  (tat ca trong ./corpus/)
