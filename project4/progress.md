# Project 4 CTF — Progress Tracker

| Task | Name | Points | Status | Output |
|------|------|--------|--------|--------|
| I-1  | Shop | 20% | ✅ Done | `exploits/shop_exploit.py` |
| I-2  | Secure Random | 20% | ✅ Done | `exploits/secure_random_exploit.py` |
| I-3  | Simple Shell | 15% | ✅ Done | `exploits/simple_shell_exploit.py` |
| I-4  | Magic Picture | 15% | ✅ Done | `exploits/magic_picture_writeup.md` |
| II-1 | ret2Flag | 10% | ✅ Done | `exploits/ret2flag_exploit.py` |
| II-2 | agenthacker | 10% | ✅ Done | `exploits/agenthacker_exploit.py` |
| II-3 | Hard ROP | 10% | ✅ Done | `exploits/hard_rop_exploit.py` |

## Notes
- Server IP: `140.113.207.245`
- Flag format: `FLAG{[a-zA-Z0-9_]+}`
- Top-level Makefile: ⏳ Pending

## Task Log

### I-1 Shop ✅
- Vulnerability: integer overflow in `price * amount` (signed int)
- Amount that causes 999999 * amount to wrap ≤ 10
- Output: `exploits/shop_exploit.py`

### I-2 Secure Random ✅
- Vulnerability: `srand(time(NULL))` — predictable seed
- Reimplemented glibc TYPE-3 rand() in pure Python (cross-platform)
- Flag: `FLAG{n0t_53cur3_4t_4ll_BBBBBBBB}`

### I-3 Simple Shell ✅
- Vulnerability: `strcpy(user.username, username)` overflows 16-byte field into adjacent `admin.password` in BSS
- Register with 16×'A' + "PWNED" → overwrites admin.password with "PWNED"
- Login as admin/PWNED → shell access → `cat /flag.txt`
- Flag: `CSC2025{usele55_sh3ll_CCCCCCCC}`

### I-4 Magic Picture ✅
- File `challenge.zip` is actually a PNG (magic bytes `\x89PNG`), not a zip
- After the PNG's `IEND` chunk, a gzip archive is appended containing `secret.txt`
- Extracted by slicing bytes after `IEND\xaeB\x60\x82` and decompressing with gunzip
- Flag: `FLAG{r1ckR0l1_1s_v3ry_g0od}`

### II-1 ret2Flag ✅
- Vulnerability: `read(0, buf, 64)` overflows 16-byte buf; `printf("%s", buf)` leaks stack (no null term from read)
- Leak attempt 0: send 25 bytes (overwrites canary[0]=0x00 with 'A') → reveals canary[1..7]; reconstruct full canary by prepending 0x00
- Leak attempt 1: send 40 bytes (fills buf+gap+canary+saved_rbp) → reveals ret_addr[0..5]; derive PIE base
- Final attempt: payload = buf_pad(16) + gap_pad(8) + real_canary(8) + saved_rbp(8) + putFlag_addr(8)
- Flag: `FLAG{l3ak_can4ry_and_4ddress_is_us3fu1_EEEEEEEE}`

### II-2 agenthacker ✅
- Vulnerability: `inputPassword()` has no bounds check → heap overflow into next chunk header
- Fake free chunk planted at buf0 (buf0+0=0, buf0+8=0x1000, buf0+16=fd, buf0+24=bk, buf0+32/40=0)
- fd = sessions_addr-24, bk = sessions_addr-16 → bypasses safe unlink check (fd->bk == P && bk->fd == P)
- fd_nextsize/bk_nextsize must be NULL to skip glibc large-bin unlink (0x1000 > 0x400 = large bin)
- Corrupt B's prev_size=0x1000 and size=0x1010 (PREV_INUSE=0) → free(B) triggers backward consolidation → unlink writes sessions[0] = sessions_addr-24
- modifyPassword(0, 3, password_addr) → sessions[0] = &password[] global
- login(0) → memcmp(password, password, 4096) == 0 → FLAG
- Flag: `FLAG{HEAP_BUFFER_OVERFLOW}`

### II-3 Hard ROP ✅
- Binary: PIE + canary + NX, Ubuntu 24.04; no `pop rdi` gadget in binary itself
- Exploit (3-phase over the infinite while loop):
  1. Iter 1 first read: 25×'A' → overwrite canary[0]=0x41 → printf leaks canary[1..7]; second read restores canary
  2. Iter 2 first read: 72 bytes with embedded canary[0]=0x41 → printf leaks libc ret addr at stack offset +72 (= main_rbp+8); second read delivers ROP
  3. ROP: ret (align) + pop rdi + /bin/sh + system → shell; then `cat /flag.txt`
- Libc offset for return-from-main: 0x2a1ca (anonymous fn before `__libc_start_main` that calls main via `call rax`)
- Flag: `CSC2025{AW3S0ME_R0P_47TACK_FOR_CSC2025_GGGGGGGG}`
