# Makefile — WFB-NG Frame-Aware
#
# Prerequisites:
#   sudo apt install libsodium-dev libpcap-dev
#
#   Copy these files from the original wfb-ng/src/ into src/ before building:
#     zfex.c  zfex.h  radiotap.c  radiotap.h
#
# Build:
#   make            — build both binaries
#   make clean      — remove build artefacts
#   make install    — install to /usr/local/bin

CXX      ?= g++
CC       ?= gcc
CXXFLAGS := -Wall -Wextra -O2 -std=gnu++17
CFLAGS   := -Wall -Wextra -O2 -std=gnu17 -Wno-address-of-packed-member
LDFLAGS  := -lsodium -lpcap

SRC := src

# Object files for each binary
TX_OBJS := $(SRC)/tx.o $(SRC)/zfex.o $(SRC)/radiotap.o
RX_OBJS := $(SRC)/rx.o $(SRC)/zfex.o $(SRC)/radiotap.o

.PHONY: all clean install keys

all: wfb_tx_fa wfb_rx_fa

wfb_tx_fa: $(TX_OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)
	@echo "Built: $@"

wfb_rx_fa: $(RX_OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)
	@echo "Built: $@"

$(SRC)/tx.o: $(SRC)/tx.cpp $(SRC)/wifibroadcast.hpp $(SRC)/zfex.h
	$(CXX) $(CXXFLAGS) -c -o $@ $<

$(SRC)/rx.o: $(SRC)/rx.cpp $(SRC)/wifibroadcast.hpp $(SRC)/zfex.h
	$(CXX) $(CXXFLAGS) -c -o $@ $<

$(SRC)/zfex.o: $(SRC)/zfex.c $(SRC)/zfex.h
	$(CC) $(CFLAGS) -c -o $@ $<

$(SRC)/radiotap.o: $(SRC)/radiotap.c
	$(CC) $(CFLAGS) -c -o $@ $<

# Generate TX and RX keypairs using wfb_keygen from the original wfb-ng,
# or use this simple OpenSSL-based fallback for testing:
keys:
	@echo "Generating keypairs with libsodium (requires sodium-utils or wfb_keygen)..."
	@which wfb_keygen >/dev/null 2>&1 && wfb_keygen || \
	    python3 -c "\
import sys, os; \
sys.path.insert(0, '.'); \
from ctypes import cdll, create_string_buffer; \
lib = cdll.LoadLibrary('libsodium.so'); \
pk_tx = create_string_buffer(32); sk_tx = create_string_buffer(32); \
pk_rx = create_string_buffer(32); sk_rx = create_string_buffer(32); \
lib.crypto_box_keypair(pk_tx, sk_tx); \
lib.crypto_box_keypair(pk_rx, sk_rx); \
open('tx.key','wb').write(pk_tx.raw + sk_tx.raw); \
open('rx.key','wb').write(pk_rx.raw + sk_rx.raw); \
open('tx_pk.key','wb').write(pk_tx.raw); \
open('rx_pk.key','wb').write(pk_rx.raw); \
print('Generated: tx.key (pk+sk), rx.key (pk+sk), tx_pk.key, rx_pk.key'); \
"

install: wfb_tx_fa wfb_rx_fa
	install -m 755 wfb_tx_fa /usr/local/bin/
	install -m 755 wfb_rx_fa /usr/local/bin/
	@echo "Installed to /usr/local/bin/"

clean:
	rm -f wfb_tx_fa wfb_rx_fa $(SRC)/*.o
