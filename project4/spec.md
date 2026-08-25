# Project 4: Capture The Flag (CTF) — Specification

## Course Info

- **Course**: Computer Security Capstone, Spring 2026
- **Instructor**: Prof. Chi-Yu Li, Computer Science Department, National Yang Ming Chiao Tung University
- **TA**: Sunwei Chu (email: csc2026@nemslab.tw)

## Overview

This is a CTF (Capture The Flag) project. Students must exploit programming bugs, use Linux system knowledge, and perform reverse-engineering to capture flags from a remote server. Each challenge yields a flag in the format `FLAG{[a-zA-Z0-9_]+}`.

## Environment

- **Server IP**: `140.113.207.245`
- **Server OS**: Ubuntu 24.04
- **Connection**: `nc <ip> <port>` (port varies per task)
- **Tools**: Python with pwntools is recommended; any language/library is allowed.
- **Executable/source files**: Download from e3 (course platform).

## Rules

- Individual work only (one student = one team). Discussion allowed, collaboration prohibited.
- If server is down, email TA immediately at csc2026@nemslab.tw listing which tasks are affected.

## Deliverables

For each task (except Task I-4):

1. **Exploit program** — must be automated (no user interaction to get flag).
2. **Makefile** — compiles source into **seven** executable files (one per task that requires submission).
3. For online tasks: program accepts only server IP and port as input.
4. For local tasks: program accepts only file path as input.
5. Must print the flag to stdout.
6. **Do NOT hardcode the flag** in your program.
7. Demo your programs to the TA.

---

## Task I: Basic CTF Problems (70%)

### Task I-1: Shop (20%)

| Field | Value |
|-------|-------|
| **Port** | 30173 |
| **Goal** | Simple buffer overflow |
| **Category** | Buffer overflow |

**What to do**: Exploit a simple buffer overflow vulnerability in the shop program.

---

### Task I-2: Secure Random (20%)

| Field | Value |
|-------|-------|
| **Port** | 30171 |
| **Goal** | Learn about the glibc PRNG |
| **Category** | PRNG prediction |

**Hints**:
- Is the random function really random?
- Make sure you have **time synchronization** in your environment (NTP).
- The glibc `rand()` uses `srand(time(NULL))` or similar — predict the seed to predict outputs.

---

### Task I-3: Simple Shell (15%)

| Field | Value |
|-------|-------|
| **Port** | 30172 |
| **Goal** | Identify basic logic flaw and buffer overflow in source code |
| **Category** | Logic flaw + buffer overflow |

**Hints**:
- Inspect the code: where can buffer overflow occur?
- What can you modify via the overflow?
- Use gdb to inspect the impact of overflow.
- Consider installing gdb extensions like **gef**.

---

### Task I-4: Magic Picture (15%)

| Field | Value |
|-------|-------|
| **Port** | None (local/offline task) |
| **Goal** | Learn magic numbers |
| **Category** | File forensics / steganography |

**Special rules**:
- **No program submission required** for this task.
- Must be ready to **demo to TA** how you found the flag.

**Hint**: Try to find the flag hidden inside the **file** itself (examine magic numbers, file headers, embedded data).

---

## Task II: Advanced CTF Problems (30%)

### Task II-1: ret2Flag (10%)

| Field | Value |
|-------|-------|
| **Port** | 30174 |
| **Goal** | Exploit buffer overflow to control program flow (return-to-function) |
| **Category** | Stack buffer overflow / ret2win |

**Hints**:
- Inspect the code: where can buffer overflow occur?
- How can you bypass **canary** protection?
- How can you find the function address? (look for `putFlag` or similar)
- **Try to leak the information you need** (canary, addresses).

---

### Task II-2: agenthacker (10%)

| Field | Value |
|-------|-------|
| **Port** | 30175 |
| **Goal** | Exploit glibc unlink with heap buffer overflow |
| **Category** | Heap exploitation (unsafe unlink) |

**What to do**: Use a heap buffer overflow to corrupt heap metadata and exploit the glibc `unlink` macro to gain control.

---

### Task II-3: Hard ROP (10%)

| Field | Value |
|-------|-------|
| **Port** | 30176 |
| **Goal** | ROP (Return-Oriented Programming) with libc gadgets |
| **Category** | ROP chain |

**Hints**:
- First, leak everything you need (libc base address, etc.).
- Use **libc gadgets** to build a ROP chain (e.g., `system("/bin/sh")` or `execve`).

---

## Quick Reference: Ports

| Task | Name | Port | Weight |
|------|------|------|--------|
| I-1 | Shop | 30173 | 20% |
| I-2 | Secure Random | 30171 | 20% |
| I-3 | Simple Shell | 30172 | 15% |
| I-4 | Magic Picture | N/A (local) | 15% |
| II-1 | ret2Flag | 30174 | 10% |
| II-2 | agenthacker | 30175 | 10% |
| II-3 | Hard ROP | 30176 | 10% |

## Summary of Techniques Required

- **Task I-1**: Basic stack buffer overflow
- **Task I-2**: PRNG seed prediction (glibc `rand`/`srand` with `time()`)
- **Task I-3**: Source code auditing, logic flaw exploitation, buffer overflow with gdb
- **Task I-4**: File format analysis, magic number identification, steganography
- **Task II-1**: Stack overflow + canary bypass + return address overwrite (info leak needed)
- **Task II-2**: Heap overflow + glibc unsafe unlink exploitation
- **Task II-3**: ROP chain construction using libc gadgets (requires libc base leak)
