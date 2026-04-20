# WFB-NG Frame-Aware

A drop-in replacement for `wfb_tx` / `wfb_rx` that understands H.264 and
H.265 RTP frame structure.  FEC blocks are aligned to video frame boundaries,
recovered fragments have their exact payload lengths restored, and broken
non-keyframe blocks are dropped cleanly instead of fed as garbage to the
decoder.

---

## Problem statement

Stock wfb-ng treats every UDP packet as opaque data.  FEC blocks are closed
either when they fill to *k* packets or after a timer fires.  For video this
causes three concrete problems:

| Problem | Stock | Frame-Aware |
|---------|-------|-------------|
| FEC block spans two frames | Yes — one block loss corrupts two frames | No — block closes on RTP marker bit |
| IDR arrives mid-block | Yes — parity mixed with previous P-frame | No — IDR always starts a fresh block |
| Unrecoverable P-frame block | Partial data fed to decoder → stall / artifacts | Block discarded; decoder sees clean gap |
| Latency from fec_timeout | 10-100 ms per frame on VBR streams | Zero — flush on marker bit |
| FEC-recovered shard has unknown length | Lost (data_size not recoverable from parity math alone) | Restored from DataSizeSidecar in parity[0] |

---

## Architecture

```
Drone (TX)
──────────────────────────────────────────────────────────────
Camera → encoder → RTP packetizer → UDP
                                     │
                              wfb_tx_fa  (listen UDP port)
                                     │
                  ┌──────────────────┴──────────────────────┐
                  │  for each UDP datagram:                  │
                  │  1. Parse RTP header                     │
                  │  2. Inspect NAL unit type (H.264/H.265)  │
                  │  3. Set frame_flags in WFBDataHeader     │
                  │  4. IDR start + non-empty block → flush  │
                  │  5. IDR start + empty block  → session   │
                  │  6. Add shard to FEC block               │
                  │  7. RTP marker OR block full  → flush    │
                  │     └─ write DataSizeSidecar into par[0] │
                  └──────────────────────────────────────────┘
                                     │
                     FEC encode (zfex Reed-Solomon)
                     Encrypt (chacha20poly1305_ietf)
                     802.11 monitor inject (AF_PACKET raw)

Ground (RX)
──────────────────────────────────────────────────────────────
WiFi card (monitor mode) → pcap
                                │
                         wfb_rx_fa
                                │
                    Decrypt + authenticate
                    Read frame_flags + DataSizeSidecar
                                │
                         RxRing (64-block ring)
                                │
           On FRAME_FLAG_FEC_BLOCK_END:
             ├─ All data present?  → deliver immediately
             ├─ Recoverable?       → FEC decode → deliver
             └─ Unrecoverable?
                 ├─ Keyframe → log "KEYFRAME LOST" + discard
                 └─ P-frame  → silently discard
                                │
                      UDP out → GStreamer → display
```

---

## Wire format

### Data packet

```
[WFB_PACKET_DATA (1B)]
[nonce = htole64(block_idx) ++ u8(fragment_idx) ++ 0x00 0x00 0x00  (12B)]
[chacha20poly1305_ietf ciphertext + 16B tag]
   └── plaintext:
        WFBDataHeader (12B) {
            block_idx:    u64 LE
            fragment_idx: u8     — 0..k-1 = data, k..n-1 = parity
            frame_flags:  u8     ← NEW (was reserved=0 in stock wfb-ng)
            data_size:    u16 LE — original payload bytes
        }
        payload (data_size B for data shards; block_size B for parity)
```

**Parity shard 0** only (when `frame_flags & FRAME_FLAG_PARITY_SC`):
```
payload = DataSizeSidecar (k × u16 LE) + parity_data (block_size B)
```
All other parity shards: `payload = parity_data (block_size B)`

### Session packet

```
[WFB_PACKET_SESSION (1B)]
[nonce_wire = htole64(epoch) (8B)]
[crypto_box_easy ciphertext + 16B MAC]
   └── plaintext: SessionBody (12B) {
        fec_type: u8    — 1 = zfec
        fec_k:    u8
        fec_n:    u8
        caps:     u8    — WFB_CAP_FRAME_AWARE (0x01)  ← NEW
        epoch:    u64 LE
       }
```

---

## frame_flags bits

| Flag | Bit | Meaning |
|------|-----|---------|
| `FRAME_FLAG_IS_VIDEO`      | 0x01 | RTP video datagram |
| `FRAME_FLAG_FRAME_END`     | 0x02 | RTP marker bit set (last packet of frame) |
| `FRAME_FLAG_KEYFRAME`      | 0x04 | IDR / SPS / PPS (H.264) or IDR / VPS / SPS / PPS (H.265) |
| `FRAME_FLAG_FEC_BLOCK_END` | 0x08 | Last data shard in this FEC block |
| `FRAME_FLAG_H265`          | 0x10 | Stream is H.265/HEVC |
| `FRAME_FLAG_PARITY_SC`     | 0x20 | This parity shard carries DataSizeSidecar prefix |

Only data shards carry meaningful `frame_flags`.  Parity shards use 0x00 or
0x20 (parity[0] sidecar marker).

---

## Key management

Two separate keypairs are used (same scheme as original wfb-ng):

```
wfb_keygen        # from original wfb-ng — generates tx.key and rx.key
                  # tx.key = TX_pk (32B) || TX_sk (32B)
                  # rx.key = RX_pk (32B) || RX_sk (32B)
```

The drone holds `tx.key` (full keypair) and `rx_pk.key` (RX public key only).
The ground station holds `rx.key` (full keypair) and `tx_pk.key` (TX public key only).

Symmetric session key: `K = crypto_box_beforenm(peer_pk, own_sk)`.

---

## Building

```bash
# 1. Install dependencies
sudo apt install libsodium-dev libpcap-dev

# 2. Clone the frame-aware repo
git clone https://github.com/PaddyP90/wfb-ng-frame-aware
cd wfb-ng-frame-aware

# 3. Copy zfex + radiotap from the original wfb-ng source tree
cp /path/to/wfb-ng/src/zfex.{c,h}     src/
cp /path/to/wfb-ng/src/radiotap.{c,h}  src/

# 4. Build
make

# 5. (Optional) Generate test keypairs
make keys
```

---

## Usage

### Drone (TX)

```bash
# H.264, MCS=1, FEC 8/12, listen on UDP 5602
sudo ./wfb_tx_fa \
    -k 8 -n 12 \
    -u 5602 -p 1 \
    -M 1 -B 20 \
    -K /etc/tx.key -P /etc/rx_pk.key \
    wlan0

# H.265
sudo ./wfb_tx_fa --h265 -k 8 -n 12 -u 5602 -K /etc/tx.key -P /etc/rx_pk.key wlan0

# Dual-card TX diversity (inject on both cards simultaneously)
sudo ./wfb_tx_fa -k 8 -n 12 -u 5602 -K /etc/tx.key -P /etc/rx_pk.key wlan0 wlan1

# Pure frame-boundary mode (no fallback timer — lowest latency)
sudo ./wfb_tx_fa --fec-timeout 0 -k 8 -n 12 -u 5602 -K /etc/tx.key -P /etc/rx_pk.key wlan0
```

### Ground station (RX)

```bash
sudo ./wfb_rx_fa \
    -K /etc/rx.key -T /etc/tx_pk.key \
    -c 127.0.0.1 -u 5600 -p 1 \
    wlan1

# Dual-card aggregation (packets from both cards merged into one stream)
sudo ./wfb_rx_fa -K /etc/rx.key -T /etc/tx_pk.key wlan1 wlan2
```

### Video decode (unchanged from stock wfb-ng)

```bash
# H.264
gst-launch-1.0 udpsrc port=5600 \
    caps='application/x-rtp,media=video,clock-rate=90000,encoding-name=H264' \
    ! rtph264depay ! avdec_h264 ! autovideosink sync=false

# H.265
gst-launch-1.0 udpsrc port=5600 \
    caps='application/x-rtp,media=video,clock-rate=90000,encoding-name=H265' \
    ! rtph265depay ! avdec_h265 ! autovideosink sync=false
```

---

## Design decisions

### FEC block = video frame (or less)

When TX sees an RTP packet with the **marker bit** set (RFC 3550 §5.3 — last
fragment of a frame), it immediately flushes the FEC block regardless of how
many data slots remain.  Unused slots are zero-padded (valid for Reed-Solomon).

For high-bitrate streams where a single frame needs more than *k* RTP packets,
the frame spans multiple FEC blocks.  The intermediate blocks are flushed when
they fill to *k* (the normal full-block path).  Only the final block of the
frame is flushed early on the marker bit.

### IDR isolation

On seeing `FRAME_FLAG_KEYFRAME` (IDR / SPS / PPS) and `block_fill_ > 0`,
the current block is flushed immediately before the keyframe packet is
accepted.  This guarantees the IDR lives in its own block(s), decodable
independently of preceding P-frames.

A session packet is also re-sent at the start of each IDR block so receivers
that tune in mid-stream can acquire FEC parameters and encryption context
without waiting for the periodic 1-second refresh.

### DataSizeSidecar — solving the recovered-shard length problem

Reed-Solomon parity over zero-padded blocks cannot recover the original
payload length of a data shard from the parity data alone.  The TX writes
a small sidecar table — *k* × uint16_t, one entry per data shard — at the
beginning of parity shard 0's plaintext.  The RX reads this table and uses
it to trim each delivered UDP datagram to its correct length even when the
data shard was reconstructed by FEC.

The sidecar is protected by the same AEAD tag as the parity shard itself.

### Drop vs corrupt

When a non-keyframe FEC block cannot be recovered (too many lost shards),
the RX discards it silently.  The downstream decoder sees a clean gap in the
RTP sequence rather than a partially-filled frame, which modern H.264/H.265
decoders handle gracefully via concealment.  Feeding partial data would
frequently cause decoder stalls, colour artifacts, or crashes.

Keyframe block loss is logged prominently; the upstream pipeline can use this
as a trigger to request an intra-refresh (e.g. via RTCP FIR).

### Backward compatibility

| Component | Compatibility |
|-----------|--------------|
| `frame_flags` byte | Zero in stock wfb-ng (reserved); old `wfb_rx` ignores it |
| `SessionBody.caps` | Old receivers accept extra bytes in the decrypted body |
| MAC address format | Identical — `57:42:<link_id[3]>:<stream_id>` |
| Encryption (`chacha20poly1305_ietf`) | Same algorithm as original wfb-ng |
| Nonce wire format | Nonce now written unencrypted on wire (first 12B); old `wfb_rx` will fail to decrypt (nonce mismatch) — not cross-compatible at data level, but session format is unchanged |

The TX and RX must both be frame-aware builds for data decryption to work.
The session packet remains readable by stock `wfb_rx` for diagnostics.

---

## License

GPLv3 — same as upstream wfb-ng.
