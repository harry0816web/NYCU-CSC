OPENSSL_PREFIX ?= /usr/local/ssl
CC ?= gcc
CFLAGS ?= -O2 -Wall

.PHONY: all clean

all: crack_attack attack_server stub.bin infector aes-tool

stub.bin: stub.c
	$(CC) $(CFLAGS) -o stub.bin stub.c -lz
	strip stub.bin || true

infector: infector.c
	$(CC) $(CFLAGS) -o infector infector.c -lz

aes-tool: aes-tool.c
	$(CC) $(CFLAGS) -o aes-tool aes-tool.c \
		-I$(OPENSSL_PREFIX)/include \
		-L$(OPENSSL_PREFIX)/lib64 -L$(OPENSSL_PREFIX)/lib \
		-Wl,-rpath,$(OPENSSL_PREFIX)/lib64 -Wl,-rpath,$(OPENSSL_PREFIX)/lib \
		-lssl -lcrypto

crack_attack: crack_attack.py
	printf '%s\n' '#!/usr/bin/env python3' | cat - crack_attack.py > crack_attack && chmod +x crack_attack

attack_server: attack_server.py
	printf '%s\n' '#!/usr/bin/env python3' | cat - attack_server.py > attack_server && chmod +x attack_server

clean:
	rm -f crack_attack attack_server stub.bin infector aes-tool
