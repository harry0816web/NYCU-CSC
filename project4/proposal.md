# Project 4 CTF — Agent Execution Proposal

## Purpose

This document is for the **main orchestrator agent**. It describes how to split work across 7 subagents (one per CTF task), what each subagent needs to know, and how to integrate the results into a final submission.

---

## Global Context

- **Server IP**: `140.113.207.245`
- **Server OS**: Ubuntu 24.04
- **Flag format**: `FLAG{[a-zA-Z0-9_]+}`
- **Language**: Python with pwntools recommended
- **Source files location**: `project4/project4/<task_name>/`
- Each task folder contains: source `.c`, compiled binary, `Makefile`, `Dockerfile`

## Final Deliverables

The main agent must assemble:

1. A top-level `Makefile` that compiles **6 exploit programs** (all tasks except I-4) into executables.
2. Each exploit must be **fully automated** — no user interaction.
3. Online tasks: accept only `<IP> <port>` as arguments.
4. Must print the flag to stdout. **No hardcoded flags.**
5. Task I-4 requires no program and no executable — only a writeup/demo explanation for the TA.

---

## Subagent Assignments

### Subagent 1: Task I-1 — Shop (20%)

**File**: `project4/project4/shop/shop.c`
**Port**: 30173
**Compilation flags**: `gcc -static -pie -fpie -fstack-protector-all -w -g -z now`

**⚠ Note**: The course slide labels this task as "simple buffer overflow," but the actual source code contains **no buffer** (no char arrays, no read/gets/strcpy). The real vulnerability is **integer overflow**. Analysis below is based on the source code.

**Vulnerability Analysis**:
The program is a shop where you buy a flag that costs 999,999 but you only have 10. The `purchase()` function:
```c
int total_price = price * amount;   // int overflow possible
if (your_money >= total_price) { ... getFlag(); }
```
- `price` = 999999, `amount` is user-controlled (must be > 0).
- **Integer overflow**: if `amount` is large enough, `price * amount` wraps around to a small or negative `int`, making `your_money >= total_price` true.
- Key constraint: `amount > 0` is checked, but `total_price` uses signed `int` multiplication which can overflow.

**Exploit Strategy**:
1. Connect to server.
2. Choose option 1 (Purchase Flag).
3. Input an `amount` that causes `999999 * amount` to overflow `int` to a value ≤ 10 (e.g., amount that makes the product wrap to a small positive or negative number).
4. Receive flag.

**Subagent Prompt**:
> You are solving CTF task "Shop". The server is at `140.113.207.245:30173`. The source is at `project4/project4/shop/shop.c`. The vulnerability is an **integer overflow** in `price * amount` where both are `int`. Find an `amount > 0` such that `999999 * amount` overflows a signed 32-bit int to a value ≤ 10. Write a Python pwntools script that connects, selects option 1, sends the crafted amount, and prints the flag. The script must accept IP and port as command-line arguments. Output: `exploits/shop_exploit.py`.

---

### Subagent 2: Task I-2 — Secure Random (20%)

**File**: `project4/project4/secure_random/secure_random.c`
**Port**: 30171
**Compilation flags**: `gcc -pie -fpie -fstack-protector-all -w -g -z now`

**Vulnerability Analysis**:
```c
unsigned int long_secure_random() {
    srand(time(NULL));           // seed = current unix timestamp
    unsigned int r[100];
    for (int i = 0; i < 100; i++) r[i] = rand() % 32323;
    for (int i = 1; i < 100; i++)
        r[i] = r[i]*r[i-1]*r[i-1]*r[i-1] + r[i]*r[i-1]*r[i-1]*3 + r[i]*r[i-1]*2 + r[i];
    return r[99];
}
```
- The seed is `time(NULL)` — deterministic if you know the current time.
- All arithmetic uses `unsigned int` (wraps mod 2^32).
- **Strategy**: replicate the exact same computation locally using the same seed (`time(NULL)` at the moment of connection).

**Important**: The exploit machine must have **time synchronized** with the server (use NTP). Try a few timestamps around the current time (t-1, t, t+1) to handle latency.

**Subagent Prompt**:
> You are solving CTF task "Secure Random". Server: `140.113.207.245:30171`. Source: `project4/project4/secure_random/secure_random.c`. The PRNG seed is `time(NULL)`. Replicate `long_secure_random()` in Python/C using the same seed. Since the server uses glibc `srand`/`rand`, you **must use ctypes to call glibc's srand/rand** (or compile a small C helper) — Python's `random` module is NOT compatible. Try timestamps `t-1, t, t+1` to handle network latency. Write a pwntools script accepting IP and port. Output: `exploits/secure_random_exploit.py`.

---

### Subagent 3: Task I-3 — Simple Shell (15%)

**File**: `project4/project4/simple_shell/simple_shell.c`
**Port**: 30172
**Compilation flags**: `gcc -pie -fpie -fstack-protector-all -w -g -z now`

**Vulnerability Analysis**:
```c
struct User {
    char password[16];
    char username[16];
};
struct User user;    // global
struct User admin;   // global
bool is_admin;       // global
bool is_login;       // global
```
- `register_user()` reads username/password into local buffers of size 32, then `strcpy`s them into `user.username` (16 bytes) and `user.password` (16 bytes).
- `read_string()` reads up to `sizeof(struct User)` = 32 bytes into a 32-byte local buffer — no overflow there.
- **But `strcpy(user.password, password)` and `strcpy(user.username, username)` have no length check** — if the input is up to 31 chars (+ null), it can overflow the 16-byte fields in the global `struct User`.
- The globals layout in BSS: `user` (32 bytes), `admin` (32 bytes), `is_admin`, `is_login`. Since `user` is declared before `admin`, overflowing `user.username` (offset 16 within `user`) can overwrite `admin.password` and `admin.username`.
- **Strategy**: Register with a crafted username that overflows into `admin.password` and `admin.username`, then login as admin with the known overwritten credentials, then use option 3 to `exec_program()` and run `cat /flag*` or similar.

**Subagent Prompt**:
> You are solving CTF task "Simple Shell". Server: `140.113.207.245:30172`. Source: `project4/project4/simple_shell/simple_shell.c`. The vulnerability is in `register_user()`: `strcpy` copies up to 31 bytes into 16-byte fields in a global struct, overflowing into the adjacent `admin` struct. Plan: (1) register with a username that overwrites `admin.password` and `admin.username` to known values, (2) login as admin with those values, (3) use exec_program to run `cat /home/*/flag*` or `env | grep FLAG` to get the flag. Carefully figure out the BSS layout of `user`, `admin`, `is_admin`, `is_login` to craft the overflow. Write a pwntools script accepting IP and port. Output: `exploits/simple_shell_exploit.py`.

---

### Subagent 4: Task I-4 — Magic Picture (15%)

**File**: `project4/project4/magicPicture/challenge.zip`
**Port**: None (offline/local)
**No program submission required.**

**Vulnerability Analysis**:
This is a forensics/steganography challenge. The flag is hidden inside a file (likely an image). Approaches:
- Check file magic bytes / `file` command output.
- Use `binwalk` to find embedded files.
- Use `strings` to search for `FLAG{`.
- Check for appended data after the image EOF marker.
- Examine EXIF metadata.
- Try `steghide`, `zsteg`, or LSB extraction if it's a PNG/BMP.

**Subagent Prompt**:
> You are solving CTF task "Magic Picture". The challenge file is `project4/project4/magicPicture/challenge.zip`. First unzip it, then analyze the resulting file(s). Use `file`, `strings`, `binwalk`, `xxd`, `exiftool`, and any other forensics tools to find the flag (format: `FLAG{...}`). The hint says "find the flag inside the file" and "learn magic numbers". Write a short writeup explaining how you found the flag. No exploit program needed — just find the flag and document the method. Output: `exploits/magic_picture_writeup.md` containing the flag and method.

---

### Subagent 5: Task II-1 — ret2Flag (10%)

**File**: `project4/project4/ret2flag/ret2flag.c`
**Port**: 30174
**Compilation flags**: `gcc -fstack-protector-all -w -g` (no PIE flag! but default may still be PIE on Ubuntu 24.04)

**Vulnerability Analysis**:
```c
char password[16];  // global, filled from /dev/urandom
void try() {
    char buf[16];
    for (int i = 0; i < 5; i++) {
        read(0, buf, 64);              // BOF: reads 64 into 16-byte buf
        printf("Your password is %s", buf);  // format string-like info leak
        if (strcmp(buf, password) == 0) { putFlag(); }
    }
}
```
- `read(0, buf, 64)` overflows `buf[16]` by 48 bytes — can overwrite saved canary, saved RBP, return address.
- `printf("Your password is %s", buf)` leaks stack contents if buf has no null terminator (since `read` doesn't null-terminate).
- **5 attempts** in a loop — can use early attempts to leak canary and addresses, then final attempt to overwrite return address to `putFlag`.
- Stack canary is present (`-fstack-protector-all`). Need to leak it first.
- Need to check if PIE is enabled. If PIE, also need to leak a code address to compute `putFlag` offset.

**Exploit Strategy**:
1. **Attempt 1-2**: Send exactly 16+ bytes to overflow past `buf` and leak the canary and return address via `printf("%s", buf)`.
2. **Attempt 3+**: Craft payload: `buf[16] + canary + saved_rbp + putFlag_addr` to redirect execution.

**Subagent Prompt**:
> You are solving CTF task "ret2Flag". Server: `140.113.207.245:30174`. Source: `project4/project4/ret2flag/ret2flag.c`. Binary: `project4/project4/ret2flag/ret2flag`. The vulnerability is `read(0, buf, 64)` into a 16-byte buffer, with 5 attempts. Canary is enabled (`-fstack-protector-all`). Use the `printf` info leak to extract the stack canary and (if PIE) a code address. Then overwrite the return address to jump to `putFlag()`. First, run `checksec` on the binary to determine exact protections (PIE, NX, RELRO, canary). Then analyze the stack layout with gdb/objdump to determine offsets. Write a pwntools script accepting IP and port. Output: `exploits/ret2flag_exploit.py`.

---

### Subagent 6: Task II-2 — agenthacker (10%)

**File**: `project4/project4/agenthacker/agenthacker.c`
**Port**: 30175
**Compilation flags**: `gcc -static -no-pie -fno-stack-protector -w -g -z now`

**Vulnerability Analysis**:
This is a heap exploitation challenge. Key observations:
- **No PIE, no canary, static binary** — addresses are fixed.
- `sessions[n]` — array of 16 `malloc(4096)` pointers.
- `inputPassword()`: reads into `sessions[n]` byte by byte until `\n` — **no bounds check**, can write beyond the 4096-byte chunk (heap overflow).
- `modifyPassword()`: writes a `uint64_t` at a controlled position within a chunk, but bounded to `[0, BUFFER_SIZE/8)`.
- `closeSession()`: frees and NULLs the pointer.
- `login()`: generates a random password and compares — essentially impossible to guess.
- **Heap overflow via `inputPassword`**: overflow from one chunk into the next chunk's metadata to exploit glibc's `unlink` macro.
- Since it's static + no-pie, you can target known GOT-like addresses or function pointers.

**Exploit Strategy**:
- Allocate two adjacent sessions.
- Use `inputPassword` on the first to overflow into the second chunk's header, creating a fake freed chunk to trigger `unlink` on the next `free`.
- Use unsafe unlink to get an arbitrary write, then overwrite a function pointer (or return address) to redirect to code that prints the flag (e.g., call `puts(getenv("FLAG"))`).

**Subagent Prompt**:
> You are solving CTF task "agenthacker". Server: `140.113.207.245:30175`. Source: `project4/project4/agenthacker/agenthacker.c`. Binary: `project4/project4/agenthacker/agenthacker`. Protections: **static, no-pie, no-canary**. The vulnerability is an unbounded heap overflow in `inputPassword()` (reads until `\n` into a 4096-byte malloc chunk). This is a glibc **unsafe unlink** exploitation challenge. Analyze the binary to find usable targets for the arbitrary write (GOT is not available since static — look for `__free_hook`, `__malloc_hook`, or overwrite a function pointer in BSS like `sessions[]`). The goal is to redirect execution to print `getenv("FLAG")`. Write a pwntools script accepting IP and port. Output: `exploits/agenthacker_exploit.py`.

---

### Subagent 7: Task II-3 — Hard ROP (10%)

**File**: `project4/project4/hard_rop/hard_rop.c`
**Port**: 30176
**Compilation flags**: `gcc -pie -fpie -fstack-protector-all -w -g -z now`
**Provided libc**: `project4/project4/hard_rop/libc.so.6`

**Vulnerability Analysis**:
```c
void awesome() {
    char buf[16];
    read(0, buf, 256);    // massive BOF: 256 into 16
    printf("CSC2026 and %s are awesome!!!\n", buf);  // info leak
    read(0, buf, 256);    // second BOF
    return;
}
int main() { while(1) { awesome(); } }
```
- **Two overflows per call**, and `awesome()` is called in an infinite loop.
- First `read`: overflow to leak canary + PIE base + libc base via `printf("%s", buf)`.
- Second `read`: overwrite return address with a ROP chain.
- PIE + canary + full RELRO + NX are all enabled — need to leak everything.
- Provided `libc.so.6` allows computing gadget offsets.

**Exploit Strategy**:
1. **Round 1, read 1**: Send enough bytes to reach past canary and leak canary + saved RBP + return address from the `printf` output.
2. **Round 1, read 2**: Send a safe payload (or just `\n`) to survive the return, so the `while(1)` loops back.
3. **Round 2, read 1**: Optionally leak more (libc address from stack if not yet obtained).
4. **Round 2, read 2**: Build ROP chain using libc gadgets: `pop rdi; ret` → address of `/bin/sh` → `system()`. Overwrite canary correctly + craft the chain.
5. Get shell, then `cat /flag*` or `echo $FLAG`.

**Subagent Prompt**:
> You are solving CTF task "Hard ROP". Server: `140.113.207.245:30176`. Source: `project4/project4/hard_rop/hard_rop.c`. Binary: `project4/project4/hard_rop/hard_rop`. Libc: `project4/project4/hard_rop/libc.so.6`. All protections enabled: PIE, canary, full RELRO, NX. The vulnerability is `read(0, buf, 256)` into a 16-byte buffer, called **twice** per `awesome()` call, which loops forever. Use the first overflow + `printf` to leak canary, PIE base, and a libc address. Use a subsequent overflow to build a ROP chain with libc gadgets (`system("/bin/sh")` or `execve`). Run `checksec` on both the binary and libc. Use `ROPgadget` or `ropper` to find gadgets. Write a pwntools script accepting IP and port. Output: `exploits/hard_rop_exploit.py`.

---

## Orchestrator Instructions

### Workflow

1. **Create directory**: `mkdir -p exploits/`
2. **Spawn 7 subagents** (can parallelize independent ones):
   - Subagents 1-4 (Task I) can all run in parallel.
   - Subagents 5-7 (Task II) can all run in parallel.
   - All 7 are independent of each other.
3. **Collect outputs** from each subagent into `exploits/`.
4. **Create top-level Makefile** that compiles/prepares the 6 exploit programs (Task I-4 has no program).
5. **Test each exploit** against the live server to verify flags are captured.
6. **Integration check**: ensure each exploit prints only the flag to stdout, accepts correct arguments, and has no hardcoded flags.

### Subagent Environment Requirements

Each subagent needs:
- Python 3 with `pwntools` installed (`pip install pwntools`)
- `checksec` (comes with pwntools)
- For binary analysis: `objdump`, `readelf`, `gdb`, `ROPgadget` or `ropper`
- For Task I-4: `binwalk`, `strings`, `file`, `xxd`, optionally `steghide`/`zsteg`/`exiftool`
- Network access to `140.113.207.245`
- Time synchronization (NTP) for Task I-2

### File Structure After Completion

```
project4/
├── spec.md
├── proposal.md
├── Makefile                    ← top-level, compiles all exploits
├── exploits/
│   ├── shop_exploit.py
│   ├── secure_random_exploit.py
│   ├── simple_shell_exploit.py
│   ├── magic_picture_writeup.md
│   ├── ret2flag_exploit.py
│   ├── agenthacker_exploit.py
│   └── hard_rop_exploit.py
└── project4/                   ← original challenge files
    ├── shop/
    ├── secure_random/
    ├── simple_shell/
    ├── magicPicture/
    ├── ret2flag/
    ├── agenthacker/
    └── hard_rop/
```

### Top-Level Makefile Template

Each Python exploit script is wrapped into a shell-script executable so `make` produces 6 runnable files as the spec requires. The wrapper forwards all arguments (`$@`) to the underlying Python script.

```makefile
EXPLOITS = shop secure_random simple_shell ret2flag agenthacker hard_rop

all: $(EXPLOITS)

# Generic rule: for each target, generate a shell wrapper that calls the .py script
# Usage: ./shop <IP> <port>
define WRAPPER_RULE
$(1):
	@echo '#!/usr/bin/env bash' > $(1)
	@echo 'DIR="$$$$(cd "$$$$(dirname "$$$$0")" && pwd)"' >> $(1)
	@echo 'exec python3 "$$$$DIR/exploits/$(1)_exploit.py" "$$$$@"' >> $(1)
	@chmod +x $(1)
	@chmod +x exploits/$(1)_exploit.py
	@echo "Built $(1)"
endef

$(foreach e,$(EXPLOITS),$(eval $(call WRAPPER_RULE,$(e))))

clean:
	rm -f $(EXPLOITS)

.PHONY: all clean $(EXPLOITS)
```

This means `./shop 140.113.207.245 30173` will automatically run `exploits/shop_exploit.py 140.113.207.245 30173`.

### Verification Checklist

For each task (main agent must verify after subagent completes):

- [ ] Exploit runs without user interaction
- [ ] Accepts only `IP port` (or file path for I-4) as arguments
- [ ] Prints `FLAG{...}` to stdout
- [ ] No hardcoded flag in source
- [ ] Works against the live server
- [ ] Code is clean and commented
