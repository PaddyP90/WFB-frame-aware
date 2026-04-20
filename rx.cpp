// rx.cpp — WFB-NG Frame-Aware Receiver (wfb_rx_fa)
//
// Differences from stock wfb_rx
// ──────────────────────────────
// 1. Reads frame_flags from WFBDataHeader; tracks per-block frame type.
//
// 2. Detects FRAME_FLAG_FEC_BLOCK_END and triggers eager FEC recovery
//    immediately — no waiting for a block-timeout timer.
//
// 3. Reads DataSizeSidecar from the first parity shard so FEC-recovered
//    data shards have their exact original payload lengths restored.
//
// 4. Silently drops unrecoverable non-keyframe blocks (clean gap to decoder
//    is better than partial/corrupted data).
//
// 5. Logs keyframe block loss prominently.
//
// Encryption model (matches tx.cpp / original wfb-ng)
// ─────────────────────────────────────────────────────
//  • Session key K = crypto_box_beforenm(tx_pk, rx_sk)
//  • Data:    crypto_aead_chacha20poly1305_ietf_decrypt(K, nonce from wire)
//  • Session: crypto_box_open_easy(rx_sk, tx_pk, nonce from wire)
//
// Compile:
//   g++ -O2 -std=gnu++17 -o wfb_rx_fa rx.cpp zfex.c radiotap.c \
//       -lsodium -lpcap -lpthread

#include <algorithm>
#include <array>
#include <cassert>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include <arpa/inet.h>
#include <endian.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <pcap/pcap.h>
#include <sodium.h>

#include "wifibroadcast.hpp"

extern "C" {
#include "zfex.h"   // fec_new / fec_free / fec_decode
}

// ---------------------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------------------

[[noreturn]] static void die(const char *msg) { perror(msg); exit(EXIT_FAILURE); }

static uint64_t now_us() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000
         + static_cast<uint64_t>(ts.tv_nsec) / 1000;
}

// ---------------------------------------------------------------------------
// FecDecoder — wraps zfex, caches fec_t contexts by (k, n)
// ---------------------------------------------------------------------------

class FecDecoder {
public:
    FecDecoder() = default;
    ~FecDecoder() {
        for (auto &[key, ctx] : cache_) fec_free(ctx);
    }

    // Attempt to recover missing data shards from a FEC block.
    //
    // @param fec_k        number of data shards
    // @param fec_n        total shards (data + parity)
    // @param present      array[fec_n] of pointers; non-null = shard received
    // @param recover_out  array[fec_k] of pointers; recovered data goes here
    //                     (caller allocates; only entries with present[i]==null
    //                     and i < fec_k are written)
    // @param block_size   bytes per shard
    // @return true on success
    bool decode(int fec_k, int fec_n,
                const uint8_t * const *present,
                uint8_t **recover_out,
                size_t block_size)
    {
        fec_t *ctx = get_ctx(fec_k, fec_n);

        // Build inpkts[k] and their indices.  We pick the first k non-null shards.
        std::vector<const gf*> inpkts;
        std::vector<unsigned>  indices;
        inpkts.reserve(fec_k);
        indices.reserve(fec_k);

        for (int i = 0; i < fec_n && static_cast<int>(inpkts.size()) < fec_k; ++i) {
            if (present[i]) {
                inpkts.push_back(reinterpret_cast<const gf*>(present[i]));
                indices.push_back(static_cast<unsigned>(i));
            }
        }
        if (static_cast<int>(inpkts.size()) < fec_k) return false;

        // outpkts: only for missing DATA shards (indices < k).
        // Per zfex API: outpkts[j] receives the recovered data for the
        // missing primary shard whose index corresponds to the j-th missing slot.
        std::vector<gf*>     outpkts;
        outpkts.reserve(fec_k);
        for (int i = 0; i < fec_k; ++i) {
            if (!present[i])
                outpkts.push_back(reinterpret_cast<gf*>(recover_out[i]));
        }

        fec_decode(ctx,
                   inpkts.data(),
                   outpkts.data(),
                   indices.data(),
                   block_size);
        return true;
    }

private:
    fec_t *get_ctx(int k, int n) {
        auto key = std::make_pair(k, n);
        auto it = cache_.find(key);
        if (it != cache_.end()) return it->second;
        fec_t *ctx = fec_new(k, n);
        if (!ctx) throw std::runtime_error("fec_new failed");
        cache_[key] = ctx;
        return ctx;
    }

    std::map<std::pair<int,int>, fec_t*> cache_;
};

// ---------------------------------------------------------------------------
// FecBlock — state for one in-flight FEC block
// ---------------------------------------------------------------------------

struct Fragment {
    std::vector<uint8_t> data;       // raw bytes, padded to block_size
    uint16_t             data_size;  // original payload length (0 if unknown/parity)
    uint8_t              frame_flags;
    bool                 present;
};

struct FecBlock {
    uint64_t block_idx   = 0;
    uint64_t arrived_us  = 0;
    int      fec_k       = 0;
    int      fec_n       = 0;
    size_t   block_size  = 0;  // max payload len seen; = FEC matrix row width

    std::vector<Fragment> frags; // [fec_n]

    // Derived summary flags (union of data shard flags)
    uint8_t  block_flags  = 0;
    bool     is_keyframe  = false;
    bool     frame_end    = false;  // FRAME_FLAG_FRAME_END or FEC_BLOCK_END seen
    bool     complete     = false;  // all k data shards present (or recovered)

    // Sidecar: data_sizes for all k data shards, filled from parity[0].
    std::vector<uint16_t> sidecar; // [fec_k], 0 = not yet received

    void init(uint64_t idx, int k, int n) {
        block_idx  = idx;
        arrived_us = now_us();
        fec_k = k; fec_n = n;
        block_size  = 0;
        block_flags = 0;
        is_keyframe = false;
        frame_end   = false;
        complete    = false;
        frags.assign(n, Fragment{{}, 0, 0, false});
        sidecar.assign(k, 0);
    }

    bool empty() const { return arrived_us == 0; }

    int data_present() const {
        int c = 0;
        for (int i = 0; i < fec_k; ++i) if (frags[i].present) ++c;
        return c;
    }
    int total_present() const {
        int c = 0;
        for (const auto &f : frags) if (f.present) ++c;
        return c;
    }
    bool recoverable() const { return total_present() >= fec_k; }

    // Add a received fragment.
    void add(uint8_t frag_idx, const uint8_t *payload, size_t payload_len,
             uint16_t data_sz, uint8_t flags,
             int fec_k_param, const uint8_t *sidecar_raw, size_t sc_len)
    {
        if (frag_idx >= static_cast<uint8_t>(fec_n)) return;
        auto &f = frags[frag_idx];
        if (f.present) return; // duplicate

        // Grow block_size if needed, then resize all existing shards.
        if (payload_len > block_size) {
            block_size = payload_len;
            for (auto &x : frags) {
                if (x.present && x.data.size() < block_size)
                    x.data.resize(block_size, 0);
            }
        }

        f.data.assign(payload, payload + payload_len);
        f.data.resize(block_size, 0); // zero-pad to block_size
        f.data_size   = data_sz;
        f.frame_flags = flags;
        f.present     = true;

        // Accumulate block-level flags from data shards only.
        if (frag_idx < static_cast<uint8_t>(fec_k_param)) {
            block_flags |= flags;
            if (flags & FRAME_FLAG_KEYFRAME)      is_keyframe = true;
            if (flags & (FRAME_FLAG_FRAME_END |
                         FRAME_FLAG_FEC_BLOCK_END)) frame_end  = true;
        }

        // Parse sidecar from parity[0] (FRAME_FLAG_PARITY_SC set).
        if (frag_idx == static_cast<uint8_t>(fec_k_param) &&
            (flags & FRAME_FLAG_PARITY_SC) &&
            sidecar_raw && sc_len >= sidecar_bytes(fec_k_param))
        {
            sidecar_read(sidecar_raw, sidecar.data(), fec_k_param);
        }
    }
};

// ---------------------------------------------------------------------------
// RxRing — circular buffer of FEC blocks
// ---------------------------------------------------------------------------

class RxRing {
public:
    static constexpr int RING_SIZE = 64;

    RxRing(int k, int n) : fec_k_(k), fec_n_(n), ring_(RING_SIZE) {}

    // Return the block for block_idx, creating/initialising if needed.
    // Returns nullptr if block_idx is before the current window.
    FecBlock *get_or_alloc(uint64_t block_idx) {
        if (!front_valid_) {
            front_     = block_idx;
            front_valid_ = true;
        }
        if (block_idx < front_) return nullptr; // too old

        // Advance window if needed (evicting old blocks).
        while (block_idx >= front_ + RING_SIZE) evict_front();

        int slot = static_cast<int>(block_idx % RING_SIZE);
        FecBlock &blk = ring_[slot];
        if (blk.empty() || blk.block_idx != block_idx)
            blk.init(block_idx, fec_k_, fec_n_);
        return &blk;
    }

    // Yield all consecutive complete (or at-deadline) blocks up to max_block_idx.
    // Calls callback(blk) in order.  After calling, blocks are freed.
    void yield_up_to(uint64_t max_block_idx,
                     const std::function<void(FecBlock &)> &cb,
                     FecDecoder &dec)
    {
        while (front_valid_ && front_ <= max_block_idx) {
            int slot = static_cast<int>(front_ % RING_SIZE);
            FecBlock &blk = ring_[slot];
            if (!blk.empty() && blk.block_idx == front_) {
                attempt_recover(blk, dec);
                cb(blk);
                blk = FecBlock{}; // clear
            }
            front_++;
        }
    }

    // Yield all blocks that have been waiting longer than timeout_us.
    void yield_stale(uint64_t timeout_us,
                     const std::function<void(FecBlock &)> &cb,
                     FecDecoder &dec)
    {
        if (!front_valid_) return;
        uint64_t now = now_us();
        for (uint64_t idx = front_; idx < front_ + RING_SIZE; ++idx) {
            int slot = static_cast<int>(idx % RING_SIZE);
            FecBlock &blk = ring_[slot];
            if (blk.empty() || blk.block_idx != idx) continue;
            if (now - blk.arrived_us < timeout_us) break; // in order — stop
            attempt_recover(blk, dec);
            cb(blk);
            blk = FecBlock{};
            if (idx == front_) front_++;
        }
    }

    uint64_t front() const { return front_; }

private:
    void evict_front() {
        if (!front_valid_) return;
        int slot = static_cast<int>(front_ % RING_SIZE);
        ring_[slot] = FecBlock{};
        front_++;
    }

    // Attempt FEC recovery on blk; sets blk.complete if successful.
    void attempt_recover(FecBlock &blk, FecDecoder &dec)
    {
        if (blk.complete) return;

        int nd = blk.data_present();
        if (nd == blk.fec_k) { blk.complete = true; return; }
        if (!blk.recoverable()) return;

        size_t bs = blk.block_size;
        if (bs == 0) bs = 1;

        // Ensure all shards are padded to bs.
        for (auto &f : blk.frags) {
            if (f.present && f.data.size() < bs)
                f.data.resize(bs, 0);
        }

        // Build present[] array.
        std::vector<const uint8_t*> present(blk.fec_n, nullptr);
        for (int i = 0; i < blk.fec_n; ++i)
            if (blk.frags[i].present)
                present[i] = blk.frags[i].data.data();

        // Allocate recovery buffers for missing data shards.
        // We write into the fragment's own data buffer.
        for (int i = 0; i < blk.fec_k; ++i) {
            if (!blk.frags[i].present) {
                blk.frags[i].data.assign(bs, 0);
                blk.frags[i].present = true; // will be written by fec_decode
            }
        }
        // Build recover_out[]: pointer to each data shard's buffer.
        std::vector<uint8_t*> recover_out(blk.fec_k, nullptr);
        for (int i = 0; i < blk.fec_k; ++i)
            recover_out[i] = blk.frags[i].data.data();

        // Mark shards that were already present as nullptr in recover_out
        // so fec_decode doesn't overwrite them.
        // Actually fec_decode only writes into outpkts[] (the missing ones),
        // and we pass present[] separately.  The API is:
        //   fec_decode(ctx, inpkts[k], outpkts[missing_count], indices[k], bs)
        // outpkts[j] = buffer for j-th missing primary shard.
        // We already set this up correctly inside FecDecoder::decode().

        // Reset present[i] for shards we just pre-allocated (they were !present).
        for (int i = 0; i < blk.fec_k; ++i) {
            if (blk.frags[i].data.size() == bs)
                present[i] = blk.frags[i].data.data();
        }

        bool ok = dec.decode(blk.fec_k, blk.fec_n,
                             present.data(), recover_out.data(), bs);
        if (!ok) return;

        // Restore data_size for recovered shards from sidecar.
        for (int i = 0; i < blk.fec_k; ++i) {
            if (blk.sidecar[i] != 0)
                blk.frags[i].data_size = blk.sidecar[i];
            // If sidecar not received, data_size stays 0 — caller skips shard.
        }

        blk.complete = true;
    }

    int fec_k_, fec_n_;
    std::vector<FecBlock> ring_;
    uint64_t front_      = 0;
    bool     front_valid_= false;
};

// ---------------------------------------------------------------------------
// Session state
// ---------------------------------------------------------------------------

struct SessionState {
    bool    valid   = false;
    int     fec_k   = DEFAULT_FEC_K;
    int     fec_n   = DEFAULT_FEC_N;
    uint8_t caps    = 0;
    uint64_t epoch  = 0;
};

// ---------------------------------------------------------------------------
// Stats
// ---------------------------------------------------------------------------

struct RxStats {
    uint64_t pkts_total    = 0;
    uint64_t pkts_decrypt_fail = 0;
    uint64_t blocks_ok     = 0;
    uint64_t blocks_fec    = 0;
    uint64_t blocks_lost   = 0;
    uint64_t keyframes_lost= 0;
    uint64_t udp_out       = 0;
    uint64_t last_print    = 0;
};

// ---------------------------------------------------------------------------
// FrameAwareRx — main receiver class
// ---------------------------------------------------------------------------

class FrameAwareRx {
public:
    struct Config {
        std::string rx_key_path = "rx.key"; // our RX keypair (pk||sk)
        std::string tx_key_path = "tx.key"; // peer TX public key
        uint8_t     stream_id   = 1;
        std::string out_addr    = "127.0.0.1";
        int         out_port    = 5600;
        int         log_interval_ms     = 1000;
        // Block stale timeout (ms) — flush blocks that have been waiting.
        int         block_timeout_ms    = 100;
        // If true, drop unrecoverable non-IDR blocks entirely.
        bool        drop_broken_p_frames = true;
    };

    explicit FrameAwareRx(const Config &cfg)
        : cfg_(cfg),
          ring_(DEFAULT_FEC_K, DEFAULT_FEC_N)
    {
        if (sodium_init() < 0) throw std::runtime_error("sodium_init");

        load_keys();

        out_fd_ = socket(AF_INET, SOCK_DGRAM, 0);
        if (out_fd_ < 0) die("socket(UDP out)");
        out_addr_.sin_family = AF_INET;
        out_addr_.sin_port   = htons(static_cast<uint16_t>(cfg.out_port));
        if (inet_aton(cfg.out_addr.c_str(), &out_addr_.sin_addr) == 0)
            throw std::runtime_error("Bad output address: " + cfg.out_addr);
    }

    ~FrameAwareRx() { if (out_fd_ >= 0) close(out_fd_); }

    // Called for each captured packet (WFB payload only — radiotap + 802.11
    // headers already stripped by the caller).
    void handle(const uint8_t *wfb_payload, size_t len)
    {
        if (len < 1) return;
        stats_.pkts_total++;

        uint8_t ptype = wfb_payload[0];

        if (ptype == WFB_PACKET_SESSION) {
            parse_session(wfb_payload + 1, len - 1);
        } else if (ptype == WFB_PACKET_DATA || ptype == WFB_PACKET_FEC_ONLY) {
            if (!session_.valid) return;
            parse_data(wfb_payload + 1, len - 1, ptype);
        }
    }

    // Call periodically to flush stale blocks.
    void tick()
    {
        if (!session_.valid) return;
        uint64_t timeout_us = static_cast<uint64_t>(cfg_.block_timeout_ms) * 1000;
        ring_.yield_stale(timeout_us,
            [this](FecBlock &blk) { deliver(blk); },
            fec_dec_);
        print_stats_if_due();
    }

private:
    // ── Key loading ─────────────────────────────────────────────────────────

    void load_keys()
    {
        load_file(cfg_.rx_key_path, rx_pk_, sizeof(rx_pk_), 0);
        load_file(cfg_.rx_key_path, rx_sk_, sizeof(rx_sk_),
                  crypto_box_PUBLICKEYBYTES);
        load_file(cfg_.tx_key_path, tx_pk_, sizeof(tx_pk_), 0);
    }

    static void load_file(const std::string &path,
                          uint8_t *dst, size_t len, size_t offset)
    {
        FILE *f = fopen(path.c_str(), "rb");
        if (!f) throw std::runtime_error("Cannot open: " + path);
        if (offset) fseek(f, static_cast<long>(offset), SEEK_SET);
        if (fread(dst, 1, len, f) != len) {
            fclose(f);
            throw std::runtime_error("File too short: " + path);
        }
        fclose(f);
    }

    // ── Session packet ───────────────────────────────────────────────────────

    void parse_session(const uint8_t *body, size_t len)
    {
        // Wire: [nonce(8)] [crypto_box_easy ciphertext(sizeof(SessionBody)+MAC)]
        static constexpr size_t NONCE_WIRE = 8;
        static constexpr size_t MIN_LEN    = NONCE_WIRE + sizeof(SessionBody)
                                           + crypto_box_MACBYTES;
        if (len < MIN_LEN) return;

        // Reconstruct full 24-byte nonce from the 8-byte wire nonce.
        uint8_t nonce[crypto_box_NONCEBYTES] = {};
        memcpy(nonce, body, NONCE_WIRE);

        // Derive session key if this is the first session packet.
        // (We do it here so we don't need to call beforenm until we have a session.)
        uint8_t tmp_key[crypto_box_BEFORENMBYTES];
        if (crypto_box_beforenm(tmp_key, tx_pk_, rx_sk_) != 0) return;

        SessionBody sb = {};
        unsigned long long plain_len = 0;
        int rc = crypto_box_open_easy(
                     reinterpret_cast<uint8_t*>(&sb), &plain_len,
                     body + NONCE_WIRE, len - NONCE_WIRE,
                     nonce, tx_pk_, rx_sk_);
        // Suppress unused-result warning — plain_len is informational.
        (void)plain_len;
        if (rc != 0) { stats_.pkts_decrypt_fail++; return; }

        uint64_t epoch = le64toh(sb.epoch);
        bool changed = (!session_.valid ||
                        sb.fec_k != session_.fec_k ||
                        sb.fec_n != session_.fec_n ||
                        epoch > session_.epoch);
        if (changed) {
            session_.fec_k = sb.fec_k;
            session_.fec_n = sb.fec_n;
            session_.caps  = sb.caps;
            session_.epoch = epoch;
            session_.valid = true;

            // Derive symmetric session key for data decryption.
            if (crypto_box_beforenm(session_key_, tx_pk_, rx_sk_) != 0) {
                session_.valid = false; return;
            }

            ring_ = RxRing(sb.fec_k, sb.fec_n);

            std::cerr << "[RX] session: FEC " << (int)sb.fec_k
                      << "/" << (int)sb.fec_n
                      << " frame_aware=" << ((sb.caps & WFB_CAP_FRAME_AWARE)?"yes":"no")
                      << "\n";
        }
        (void)tmp_key;
    }

    // ── Data packet ─────────────────────────────────────────────────────────

    void parse_data(const uint8_t *body, size_t len, uint8_t ptype)
    {
        // Wire: [nonce(12)] [ciphertext + tag]
        static constexpr size_t NONCE_WIRE =
            crypto_aead_chacha20poly1305_ietf_NPUBBYTES; // 12 bytes
        static constexpr size_t MIN_LEN    =
            NONCE_WIRE + sizeof(WFBDataHeader)
            + crypto_aead_chacha20poly1305_ietf_ABYTES;
        if (len < MIN_LEN) return;

        uint8_t nonce[NONCE_WIRE];
        memcpy(nonce, body, NONCE_WIRE);

        // Decrypt.
        size_t cipher_len = len - NONCE_WIRE;
        std::vector<uint8_t> plain(cipher_len); // upper bound
        unsigned long long plain_len = 0;
        const uint8_t ad[2] = { ptype, cfg_.stream_id };

        int rc = crypto_aead_chacha20poly1305_ietf_decrypt(
                     plain.data(), &plain_len,
                     nullptr,
                     body + NONCE_WIRE, cipher_len,
                     ad, sizeof(ad),
                     nonce,
                     session_key_);
        if (rc != 0) { stats_.pkts_decrypt_fail++; return; }
        if (plain_len < sizeof(WFBDataHeader)) return;

        WFBDataHeader hdr;
        memcpy(&hdr, plain.data(), sizeof(WFBDataHeader));

        const uint8_t *payload     = plain.data() + sizeof(WFBDataHeader);
        size_t         payload_len = static_cast<size_t>(plain_len) - sizeof(WFBDataHeader);

        // For FEC_ONLY packets, payload_len may be zero (block-closing ping).
        if (ptype == WFB_PACKET_FEC_ONLY && payload_len == 0) {
            // Still trigger a yield attempt for this block.
            FecBlock *blk = ring_.get_or_alloc(hdr.block_idx);
            if (blk && (hdr.frame_flags & FRAME_FLAG_FEC_BLOCK_END)) {
                ring_.yield_up_to(hdr.block_idx,
                    [this](FecBlock &b) { deliver(b); }, fec_dec_);
            }
            return;
        }

        // Parse DataSizeSidecar from parity[0] if present.
        const uint8_t *parity_payload = payload;
        size_t         parity_len     = payload_len;
        const uint8_t *sc_raw         = nullptr;
        size_t         sc_len         = 0;

        if (hdr.fragment_idx == static_cast<uint8_t>(session_.fec_k) &&
            (hdr.frame_flags & FRAME_FLAG_PARITY_SC))
        {
            // parity[0] layout: [sidecar (k*2 B)] [parity data]
            sc_len = sidecar_bytes(session_.fec_k);
            if (payload_len >= sc_len) {
                sc_raw         = payload;
                parity_payload = payload + sc_len;
                parity_len     = payload_len - sc_len;
            }
        }

        FecBlock *blk = ring_.get_or_alloc(hdr.block_idx);
        if (!blk) return; // too old

        blk->add(hdr.fragment_idx,
                 (hdr.fragment_idx < static_cast<uint8_t>(session_.fec_k))
                     ? payload : parity_payload,
                 (hdr.fragment_idx < static_cast<uint8_t>(session_.fec_k))
                     ? payload_len : parity_len,
                 hdr.data_size,
                 hdr.frame_flags,
                 session_.fec_k,
                 sc_raw, sc_len);

        // Eager flush when FEC block end is signalled.
        if (hdr.frame_flags & FRAME_FLAG_FEC_BLOCK_END) {
            ring_.yield_up_to(hdr.block_idx,
                [this](FecBlock &b) { deliver(b); }, fec_dec_);
        }
    }

    // ── Block delivery ───────────────────────────────────────────────────────

    void deliver(FecBlock &blk)
    {
        if (blk.empty()) return;

        bool recovered = false;

        if (!blk.complete) {
            if (!blk.recoverable()) {
                stats_.blocks_lost++;
                if (blk.is_keyframe) {
                    stats_.keyframes_lost++;
                    std::cerr << "[RX] *** KEYFRAME LOST block=" << blk.block_idx << " ***\n";
                } else if (cfg_.drop_broken_p_frames) {
                    return; // silently discard partial P-frame
                }
                return;
            }
            // Should have been recovered by attempt_recover() already.
            // (yield_up_to calls attempt_recover before calling deliver.)
            if (!blk.complete) return;
            recovered = true;
        }

        if (blk.data_present() == blk.fec_k && !recovered)
            stats_.blocks_ok++;
        else
            stats_.blocks_fec++;

        // Send each data shard as a UDP datagram.
        for (int i = 0; i < blk.fec_k; ++i) {
            const auto &f = blk.frags[i];
            if (!f.present) continue;

            uint16_t ds = f.data_size;
            if (ds == 0 || ds > static_cast<uint16_t>(f.data.size())) {
                // data_size unknown (sidecar not received and shard was FEC-recovered).
                // Safest choice: skip.  With sidecar this path is rarely hit.
                continue;
            }

            sendto(out_fd_, f.data.data(), ds, 0,
                   reinterpret_cast<const sockaddr*>(&out_addr_),
                   sizeof(out_addr_));
            stats_.udp_out++;
        }
    }

    // ── Stats ────────────────────────────────────────────────────────────────

    void print_stats_if_due()
    {
        uint64_t now = now_us();
        if (now - stats_.last_print <
            static_cast<uint64_t>(cfg_.log_interval_ms) * 1000) return;
        stats_.last_print = now;
        std::cerr << "[RX] pkts=" << stats_.pkts_total
                  << " dec_fail=" << stats_.pkts_decrypt_fail
                  << " blk_ok="   << stats_.blocks_ok
                  << " blk_fec="  << stats_.blocks_fec
                  << " blk_lost=" << stats_.blocks_lost
                  << " idr_lost=" << stats_.keyframes_lost
                  << " udp_out="  << stats_.udp_out
                  << "\n";
    }

    // ── Members ─────────────────────────────────────────────────────────────

    Config cfg_;

    // Keys
    uint8_t rx_pk_[crypto_box_PUBLICKEYBYTES];
    uint8_t rx_sk_[crypto_box_SECRETKEYBYTES];
    uint8_t tx_pk_[crypto_box_PUBLICKEYBYTES];
    uint8_t session_key_[crypto_box_BEFORENMBYTES];

    // State
    SessionState session_;
    RxRing       ring_;
    FecDecoder   fec_dec_;
    RxStats      stats_;

    // Output socket
    int         out_fd_   = -1;
    sockaddr_in out_addr_ = {};
};

// ---------------------------------------------------------------------------
// pcap capture
// ---------------------------------------------------------------------------

static FrameAwareRx *g_rx = nullptr;

static void pcap_cb(uint8_t * /*user*/,
                    const struct pcap_pkthdr *hdr,
                    const uint8_t *packet)
{
    if (hdr->caplen < 4) return;

    // Read radiotap header length (LE uint16 at offset 2).
    uint16_t rt_len;
    memcpy(&rt_len, packet + 2, 2);
    rt_len = le16toh(rt_len);
    if (rt_len > hdr->caplen) return;

    // Skip to 802.11 header.
    const uint8_t *dot11 = packet + rt_len;
    size_t dot11_len = hdr->caplen - rt_len;

    // 802.11 data header is 24 bytes; WFB payload starts immediately after.
    if (dot11_len < sizeof(Ieee80211Header) + 1) return;

    const uint8_t *wfb = dot11 + sizeof(Ieee80211Header);
    size_t wfb_len = dot11_len - sizeof(Ieee80211Header);

    if (g_rx) g_rx->handle(wfb, wfb_len);
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

static volatile bool g_running = true;
static void sig_handler(int) { g_running = false; }

static void usage(const char *prog)
{
    std::cerr <<
        "Usage: " << prog << " [options] iface1 [iface2 ...]\n"
        "  -K RX_KEY         RX keypair file      (default rx.key)\n"
        "  -T TX_KEY         TX public key file   (default tx.key)\n"
        "  -c ADDR           Output UDP address   (default 127.0.0.1)\n"
        "  -u PORT           Output UDP port      (default 5600)\n"
        "  -p STREAM_ID      Radio stream id      (default 1)\n"
        "  -l MS             Stats interval ms    (default 1000)\n"
        "  -t MS             Block stale timeout  (default 100 ms)\n"
        "  --keep-broken     Forward unrecoverable blocks (not recommended)\n";
}

int main(int argc, char **argv)
{
    FrameAwareRx::Config cfg;
    std::vector<std::string> ifaces;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto nxt = [&]() -> const char* {
            if (i + 1 >= argc) { std::cerr << "Missing arg for " << a << "\n"; exit(1); }
            return argv[++i];
        };
        if      (a == "-K") cfg.rx_key_path = nxt();
        else if (a == "-T") cfg.tx_key_path = nxt();
        else if (a == "-c") cfg.out_addr = nxt();
        else if (a == "-u") cfg.out_port = atoi(nxt());
        else if (a == "-p") cfg.stream_id = static_cast<uint8_t>(atoi(nxt()));
        else if (a == "-l") cfg.log_interval_ms = atoi(nxt());
        else if (a == "-t") cfg.block_timeout_ms = atoi(nxt());
        else if (a == "--keep-broken") cfg.drop_broken_p_frames = false;
        else if (a[0] != '-') ifaces.push_back(a);
        else { std::cerr << "Unknown: " << a << "\n"; usage(argv[0]); return 1; }
    }

    if (ifaces.empty()) { usage(argv[0]); return 1; }

    std::signal(SIGINT,  sig_handler);
    std::signal(SIGTERM, sig_handler);

    FrameAwareRx rx(cfg);
    g_rx = &rx;

    // Open pcap on each interface.
    struct PcapIface {
        pcap_t *handle;
        int      fd;
    };
    std::vector<PcapIface> caps;
    caps.reserve(ifaces.size());

    for (const auto &iface : ifaces) {
        char errbuf[PCAP_ERRBUF_SIZE] = {};
        pcap_t *h = pcap_create(iface.c_str(), errbuf);
        if (!h) { std::cerr << "pcap_create " << iface << ": " << errbuf << "\n"; return 1; }
        pcap_set_snaplen(h, WIFI_MTU + 256);
        pcap_set_promisc(h, 1);
        pcap_set_timeout(h, 20);
        if (pcap_activate(h) != 0) {
            std::cerr << "pcap_activate " << iface << ": " << pcap_geterr(h) << "\n"; return 1;
        }
        // BPF: match frames whose source MAC starts with 57:42 (WB signature).
        struct bpf_program fp;
        if (pcap_compile(h, &fp, "ether[6:2] == 0x5742", 1, PCAP_NETMASK_UNKNOWN) == 0) {
            pcap_setfilter(h, &fp);
            pcap_freecode(&fp);
        }
        caps.push_back({ h, pcap_get_selectable_fd(h) });
    }

    // poll() over all capture fds + 50 ms tick resolution.
    std::vector<struct pollfd> pfds(caps.size());
    for (size_t i = 0; i < caps.size(); ++i) {
        pfds[i].fd     = caps[i].fd;
        pfds[i].events = POLLIN;
    }

    std::cerr << "[RX] wfb_rx_fa ready: " << ifaces.size()
              << " iface(s) → udp://" << cfg.out_addr << ":" << cfg.out_port << "\n";

    while (g_running) {
        int rc = poll(pfds.data(), pfds.size(), 50); // 50 ms tick
        if (rc < 0) { if (errno == EINTR) continue; die("poll"); }
        if (rc > 0) {
            for (size_t i = 0; i < caps.size(); ++i) {
                if (pfds[i].revents & POLLIN)
                    pcap_dispatch(caps[i].handle, -1, pcap_cb, nullptr);
            }
        }
        rx.tick();
    }

    for (auto &c : caps) pcap_close(c.handle);
    std::cerr << "[RX] shutdown\n";
    return 0;
}
