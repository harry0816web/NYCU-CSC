#!/usr/bin/env python3
"""
Exploit for "Secure Random" CTF challenge.

Vulnerability: srand(time(NULL)) is predictable. We replicate glibc's
srand/rand algorithm in pure Python (cross-platform, no libc.so.6 needed).

Usage: python3 secure_random_exploit.py <IP> <port>
"""

import sys
import time
from pwn import *


# ---------------------------------------------------------------------------
# Pure-Python reimplementation of glibc rand() (TYPE_3: deg=31, sep=3)
# Source: glibc stdlib/random_r.c
# ---------------------------------------------------------------------------

def _to_int32(x):
    """Truncate to signed 32-bit integer (2's complement)."""
    x = x & 0xFFFFFFFF
    if x >= 0x80000000:
        x -= 0x100000000
    return x


def glibc_srand(seed):
    """Initialize glibc TYPE_3 PRNG state from seed. Returns (state, fptr, rptr)."""
    if seed == 0:
        seed = 1

    state = [0] * 31
    state[0] = seed

    # Schrage's method: compute (16807 * prev) mod 2147483647 without overflow
    word = seed
    for i in range(1, 31):
        hi = word // 127773
        lo = word % 127773
        word = 16807 * lo - 2836 * hi
        if word < 0:
            word += 2147483647
        state[i] = word

    fptr = 3   # rand_sep for TYPE_3
    rptr = 0

    # Warm-up: discard 10 * deg = 310 outputs
    for _ in range(310):
        state[fptr] = _to_int32(state[fptr] + state[rptr])
        fptr = (fptr + 1) % 31
        rptr = (rptr + 1) % 31

    return state, fptr, rptr


def glibc_rand(state, fptr, rptr):
    """Return one rand() value and advance the state."""
    state[fptr] = _to_int32(state[fptr] + state[rptr])
    result = (state[fptr] >> 1) & 0x7FFFFFFF
    fptr = (fptr + 1) % 31
    rptr = (rptr + 1) % 31
    return result, state, fptr, rptr


# ---------------------------------------------------------------------------
# Replicate long_secure_random() from the challenge
# ---------------------------------------------------------------------------

def long_secure_random(seed):
    state, fptr, rptr = glibc_srand(seed)

    r = [0] * 100
    for i in range(100):
        val, state, fptr, rptr = glibc_rand(state, fptr, rptr)
        r[i] = val % 32323

    for i in range(1, 100):
        ri   = r[i]
        prev = r[i - 1]
        r[i] = (
            ri * prev * prev * prev
            + ri * prev * prev * 3
            + ri * prev * 2
            + ri
        ) & 0xFFFFFFFF

    return r[99]


# ---------------------------------------------------------------------------
# Main exploit
# ---------------------------------------------------------------------------

def main():
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <IP> <port>")
        sys.exit(1)

    ip   = sys.argv[1]
    port = int(sys.argv[2])

    flag = None

    # Server accepts ONE guess per connection — reconnect for each candidate.
    for delta in range(-2, 4):   # t-2 .. t+3
        t = int(time.time())
        seed = t + delta
        prediction = long_secure_random(seed)
        log.info(f"Trying seed={seed} (delta={delta:+d})  prediction={prediction}")

        conn = remote(ip, port, level="error")
        try:
            conn.recvuntil(b"\n", timeout=5)   # consume banner line
        except Exception:
            pass

        conn.sendline(str(prediction).encode())

        try:
            response = conn.recvall(timeout=5).decode(errors="replace").strip()
        except Exception:
            response = ""

        conn.close()
        log.info(f"Response: {response}")

        if "FLAG" in response or "{" in response:
            flag = response
            break

    if flag:
        for line in flag.splitlines():
            if "FLAG" in line or "{" in line:
                print(line.strip())
                return
        print(flag)
    else:
        log.error("Flag not found — server seed drifted beyond window.")
        sys.exit(1)


if __name__ == "__main__":
    main()
