// tx.cpp — WFB-NG Frame-Aware Transmitter (wfb_tx_fa)
//
// Differences from stock wfb_tx
// ──────────────────────────────
// 1. Every incoming UDP packet is parsed as an RTP datagram.
//    frame_flags (FRAME_FLAG_*) are computed and stored in WFBDataHeader.
//
// 2. FEC block is flushed immediately when the RTP marker bit is set
//    (last RTP packet of a video frame), not on a timer.
//
// 3. Keyframe (IDR / SPS / PPS) arrival with a non-empty current block
//    triggers an immediate flush of that block so the keyframe always
//    starts its own clean FEC block.
//
// 4. A session packet is re-sent before each keyframe block so late-joining
//    receivers can sync on the IDR without waiting for the periodic refresh.
//
// 5. The first parity shard carries a DataSizeSidecar (k × uint16_t) so the
//    receiver can restore original payload lengths for FEC-recovered shards.
//
// Encryption model (identical to original wfb-ng)
// ─────────────────────────────────────────────────
//  • Symmetric session key K = crypto_box_beforenm(rx_pk, tx_sk)
//  • Data:    crypto_aead_chacha20poly1305_ietf(K, nonce=htole64(block_idx))
//  • Session: crypto_box_easy(tx_sk, rx_pk, nonce=htole64(epoch))
//  • Nonce written unencrypted as first 8 bytes of each packet.
//
// Compile (after copying zfex.c/h + radiotap.c/h from upstream wfb-ng/src/):
//   g++ -O2 -std=gnu++17 -o wfb_tx_fa tx.cpp zfex.c radiotap.c \
//       -lsodium -lpthread

#include <algorithm>
#include <cassert>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include <arpa/inet.h>
#include <endian.h>
#include <fcntl.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <sodium.h>

#include "wifibroadcast.hpp"

extern "C" {
#include "zfex.h"   // fec_new / fec_free / fec_encode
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
// RadioParams
// ---------------------------------------------------------------------------

struct RadioParams {
    uint8_t mcs_index = 1;
    bool    short_gi  = false;
    bool    stbc      = false;
    bool    ldpc      = false;
    uint8_t bw        = 20; // 20 or 40 MHz
};

// Build the constant radiotap + 802.11 frame prefix.
static std::vector<uint8_t> make_frame_prefix(const RadioParams &rp,
                                               const uint8_t link_id[3],
                                               uint8_t stream_id)
{
    RadiotapHeader rt = {};
    rt.it_version = 0;
    rt.it_pad     = 0;
    rt.it_len     = sizeof(rt);
    rt.it_present = (1u << 1) | (1u << 19); // TX flags | MCS
    rt.tx_flags   = 0x08; // RADIOTAP_F_TX_NOACK
    rt.mcs_known  = 0x17; // BW|MCS_INDEX|GI|STBC|FEC(LDPC)
    rt.mcs_flags  = 0;
    if (rp.bw == 40)   rt.mcs_flags |= 0x01;
    if (rp.short_gi)   rt.mcs_flags |= 0x04;
    if (rp.stbc)       rt.mcs_flags |= 0x08;
    if (rp.ldpc)       rt.mcs_flags |= 0x10;
    rt.mcs_index  = rp.mcs_index;

    Ieee80211Header h80 = {};
    h80.frame_control[0] = 0x08; // data frame
    h80.frame_control[1] = 0x00;
    memset(h80.addr1, 0xff, 6);  // broadcast
    h80.addr2[0] = 0x57; h80.addr2[1] = 0x42; // 'W','B'
    memcpy(h80.addr2 + 2, link_id, 3);
    h80.addr2[5] = stream_id;
    memcpy(h80.addr3, h80.addr2, 6);

    std::vector<uint8_t> prefix(sizeof(rt) + sizeof(h80));
    memcpy(prefix.data(), &rt, sizeof(rt));
    memcpy(prefix.data() + sizeof(rt), &h80, sizeof(h80));
    return prefix;
}

// ---------------------------------------------------------------------------
// Raw-socket injector
// ---------------------------------------------------------------------------

class RawInjector {
public:
    explicit RawInjector(const std::string &iface) {
        fd_ = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
        if (fd_ < 0) die("socket(AF_PACKET)");

        struct ifreq ifr = {};
        strncpy(ifr.ifr_name, iface.c_str(), IFNAMSIZ - 1);
        if (ioctl(fd_, SIOCGIFINDEX, &ifr) < 0) die("SIOCGIFINDEX");

        addr_.sll_family   = AF_PACKET;
        addr_.sll_protocol = htons(ETH_P_ALL);
        addr_.sll_ifindex  = ifr.ifr_ifindex;
    }

    ~RawInjector() { if (fd_ >= 0) close(fd_); }

    void inject(const uint8_t *buf, size_t len) const {
        ssize_t rc = sendto(fd_, buf, len, 0,
                            reinterpret_cast<const sockaddr*>(&addr_),
                            sizeof(addr_));
        if (rc < 0 && errno != ENOBUFS && errno != EAGAIN)
            std::cerr << "[TX] inject: " << strerror(errno) << "\n";
    }

private:
    int         fd_   = -1;
    sockaddr_ll addr_ = {};
};

// ---------------------------------------------------------------------------
// FecEncoder — wraps zfex
// ---------------------------------------------------------------------------

class FecEncoder {
public:
    FecEncoder(int k, int n) : k_(k), n_(n) {
        if (k < 1 || n < k || n > 255)
            throw std::invalid_argument("Bad FEC params");
        ctx_ = fec_new(k, n);
        if (!ctx_) throw std::runtime_error("fec_new failed");
    }
    ~FecEncoder() { fec_free(ctx_); }

    // Encode k data shards → (n-k) parity shards.
    // All pointers must point to block_size bytes (data shards may be zero-padded).
    // parity[i] receives shard (k+i).
    void encode(const uint8_t * const *data, uint8_t **parity, size_t block_size) const {
        std::vector<unsigned> fec_idx(n_ - k_);
        for (int i = 0; i < n_ - k_; ++i) fec_idx[i] = k_ + i;
        fec_encode(ctx_,
                   reinterpret_cast<const gf * const *>(data),
                   reinterpret_cast<gf **>(parity),
                   fec_idx.data(),
                   static_cast<size_t>(n_ - k_),
                   block_size);
    }

    int k() const { return k_; }
    int n() const { return n_; }

private:
    fec_t *ctx_;
    int    k_, n_;
};

// ---------------------------------------------------------------------------
// FrameAwareTx — main transmitter class
// ---------------------------------------------------------------------------

class FrameAwareTx {
public:
    struct Config {
        // Keypair files
        std::string tx_key_path = "tx.key"; // our TX keypair (pk||sk)
        std::string rx_key_path = "rx.key"; // peer RX public key
        // FEC
        int     fec_k = DEFAULT_FEC_K;
        int     fec_n = DEFAULT_FEC_N;
        // Radio
        RadioParams radio;
        uint8_t     link_id[3]  = {0x00, 0x00, 0x01};
        uint8_t     stream_id   = 1;
        // Input
        int     udp_port  = 5602;
        bool    is_h265   = false;
        // Fallback FEC flush timeout (µs).  0 = frame-boundary-only mode.
        uint64_t fec_timeout_us    = 50000;  // 50 ms
        uint64_t session_interval_us = 1000000; // 1 s
    };

    explicit FrameAwareTx(const Config &cfg,
                          std::vector<std::unique_ptr<RawInjector>> inj)
        : cfg_(cfg), injectors_(std::move(inj)),
          fec_(cfg.fec_k, cfg.fec_n)
    {
        if (sodium_init() < 0) throw std::runtime_error("sodium_init");

        load_keys();

        frame_prefix_ = make_frame_prefix(cfg.radio, cfg.link_id, cfg.stream_id);

        // FEC block buffers: k data + (n-k) parity, each MAX_PAYLOAD_SIZE bytes
        data_shards_.assign(cfg.fec_k,
            std::vector<uint8_t>(MAX_PAYLOAD_SIZE, 0));
        parity_shards_.assign(cfg.fec_n - cfg.fec_k,
            std::vector<uint8_t>(MAX_PAYLOAD_SIZE + sidecar_bytes(cfg.fec_k), 0));
        data_sizes_.resize(cfg.fec_k, 0);

        data_ptrs_.resize(cfg.fec_k);
        parity_ptrs_.resize(cfg.fec_n - cfg.fec_k);
        for (int i = 0; i < cfg.fec_k; ++i)
            data_ptrs_[i] = data_shards_[i].data();
        for (int i = 0; i < cfg.fec_n - cfg.fec_k; ++i)
            parity_ptrs_[i] = parity_shards_[i].data() + sidecar_bytes(cfg.fec_k);

        // Scratch buffer for encryption output
        enc_buf_.resize(WIFI_MTU + crypto_aead_chacha20poly1305_ietf_ABYTES + 64);

        send_session();
        last_session_us_ = now_us();
        block_start_us_  = now_us();
    }

    // Process one incoming UDP datagram.
    void feed(const uint8_t *pkt, int len)
    {
        if (len <= 0 || len > MAX_PAYLOAD_SIZE) {
            std::cerr << "[TX] drop: bad len " << len << "\n";
            return;
        }

        uint8_t flags = inspect_rtp_flags(pkt, len, cfg_.is_h265);

        // ── Rule 1: Flush on IDR start ──────────────────────────────────
        // Keyframe flag is only set on the first RTP packet of the IDR
        // (single-NAL or FU-A start).  If the current block is non-empty,
        // flush it before accepting the IDR packet.
        bool is_kf = (flags & FRAME_FLAG_KEYFRAME) != 0;
        if (is_kf && block_fill_ > 0) flush_block();

        // ── Rule 2: Re-send session on fresh keyframe block ─────────────
        if (is_kf && block_fill_ == 0) send_session();

        // ── Accumulate into block ───────────────────────────────────────
        bool frame_end  = (flags & FRAME_FLAG_FRAME_END)  != 0;
        bool block_full = (block_fill_ + 1 == cfg_.fec_k);

        // Mark FEC_BLOCK_END on the last data shard of this block.
        if (frame_end || block_full) flags |= FRAME_FLAG_FEC_BLOCK_END;

        // Copy into data shard buffer (zeroed to MAX_PAYLOAD_SIZE).
        uint8_t *slot = data_shards_[block_fill_].data();
        memset(slot, 0, MAX_PAYLOAD_SIZE);
        memcpy(slot, pkt, len);
        data_sizes_[block_fill_] = static_cast<uint16_t>(len);

        // Track the maximum payload length in this block (= FEC block size).
        if (static_cast<size_t>(len) > block_size_cur_)
            block_size_cur_ = static_cast<size_t>(len);

        // Build WFBDataHeader for this shard.
        WFBDataHeader hdr = {};
        hdr.block_idx    = block_idx_;
        hdr.fragment_idx = static_cast<uint8_t>(block_fill_);
        hdr.frame_flags  = flags;
        hdr.data_size    = static_cast<uint16_t>(len);

        inject_data(hdr, slot, len);
        block_fill_++;

        // ── Rule 3: Flush when frame ends or block is full ───────────────
        if (frame_end || block_full) flush_block();

        // ── Periodic session refresh ────────────────────────────────────
        uint64_t now = now_us();
        if (now - last_session_us_ >= cfg_.session_interval_us) {
            send_session();
            last_session_us_ = now;
        }
    }

    // Call at ~1 ms intervals to handle fallback timeout.
    void tick()
    {
        if (block_fill_ == 0 || cfg_.fec_timeout_us == 0) return;
        if (now_us() - block_start_us_ >= cfg_.fec_timeout_us)
            flush_block();
    }

private:
    // ── Key loading ─────────────────────────────────────────────────────────

    void load_keys()
    {
        // TX keypair: crypto_box pk (32B) || crypto_box sk (32B)
        load_file(cfg_.tx_key_path, tx_pk_, sizeof(tx_pk_));
        load_file(cfg_.tx_key_path, tx_sk_, sizeof(tx_sk_),
                  crypto_box_PUBLICKEYBYTES);

        // RX public key (32B only)
        load_file(cfg_.rx_key_path, rx_pk_, sizeof(rx_pk_));

        // Derive symmetric session key for AEAD data encryption.
        if (crypto_box_beforenm(session_key_, rx_pk_, tx_sk_) != 0)
            throw std::runtime_error("crypto_box_beforenm failed");
    }

    static void load_file(const std::string &path,
                          uint8_t *dst, size_t len, size_t offset = 0)
    {
        FILE *f = fopen(path.c_str(), "rb");
        if (!f) throw std::runtime_error("Cannot open: " + path);
        if (offset && fseek(f, static_cast<long>(offset), SEEK_SET) != 0) {
            fclose(f);
            throw std::runtime_error("fseek failed: " + path);
        }
        if (fread(dst, 1, len, f) != len) {
            fclose(f);
            throw std::runtime_error("File too short: " + path);
        }
        fclose(f);
    }

    // ── FEC flush ───────────────────────────────────────────────────────────

    void flush_block()
    {
        if (block_fill_ == 0) return;

        size_t bs = block_size_cur_;
        if (bs == 0) bs = 1;

        // Zero-pad unused data shards to bs.
        for (int i = block_fill_; i < cfg_.fec_k; ++i) {
            memset(data_shards_[i].data(), 0, bs);
            data_sizes_[i] = 0; // unused slot
        }

        // FEC encode: data_ptrs_ → parity_ptrs_ (each pointing PAST the sidecar).
        fec_.encode(
            const_cast<const uint8_t **>(data_ptrs_.data()),
            parity_ptrs_.data(),
            bs);

        // Write DataSizeSidecar into the beginning of parity shard 0's buffer.
        {
            uint8_t *sc_ptr = parity_shards_[0].data();
            sidecar_write(sc_ptr, data_sizes_.data(), cfg_.fec_k);
        }

        // Inject parity shards.
        size_t sc_sz = sidecar_bytes(cfg_.fec_k);
        for (int i = 0; i < cfg_.fec_n - cfg_.fec_k; ++i) {
            WFBDataHeader hdr = {};
            hdr.block_idx    = block_idx_;
            hdr.fragment_idx = static_cast<uint8_t>(cfg_.fec_k + i);
            hdr.frame_flags  = (i == 0) ? FRAME_FLAG_PARITY_SC : FRAME_FLAG_NONE;
            // data_size for parity shards = block_size (they are opaque FEC data).
            hdr.data_size    = static_cast<uint16_t>(bs);

            // Payload for parity[0]: sidecar (sc_sz B) + parity data (bs B)
            // Payload for parity[i>0]: parity data only (bs B)
            const uint8_t *payload;
            size_t         payload_len;
            if (i == 0) {
                payload     = parity_shards_[0].data(); // starts with sidecar
                payload_len = sc_sz + bs;
            } else {
                payload     = parity_shards_[i].data() + sc_sz; // skip sidecar area
                payload_len = bs;
            }
            inject_data(hdr, payload, payload_len);
        }

        // Advance block state.
        block_idx_++;
        block_fill_    = 0;
        block_size_cur_ = 0;
        block_start_us_ = now_us();
        std::fill(data_sizes_.begin(), data_sizes_.end(), uint16_t(0));
    }

    // ── Encrypt + inject one shard ──────────────────────────────────────────

    void inject_data(const WFBDataHeader &hdr,
                     const uint8_t *payload, size_t payload_len)
    {
        // Plaintext = WFBDataHeader || payload
        size_t plain_sz = sizeof(WFBDataHeader) + payload_len;
        // Use a stack-allocated temporary for small packets, heap for large.
        std::vector<uint8_t> plain(plain_sz);
        memcpy(plain.data(), &hdr, sizeof(WFBDataHeader));
        memcpy(plain.data() + sizeof(WFBDataHeader), payload, payload_len);

        // Nonce = htole64(block_idx) — 8 bytes for ietf variant (12 bytes needed).
        // We use the ietf variant which requires a 12-byte nonce:
        //   nonce[0..7]  = block_idx (LE)
        //   nonce[8..11] = fragment_idx padded with zeros
        uint8_t nonce[crypto_aead_chacha20poly1305_ietf_NPUBBYTES] = {};
        uint64_t bi = htole64(hdr.block_idx);
        memcpy(nonce, &bi, 8);
        nonce[8] = hdr.fragment_idx; // makes per-shard nonce unique within block

        // Wire layout: [type(1)] [nonce(12)] [ciphertext + tag]
        static constexpr size_t NONCE_WIRE = crypto_aead_chacha20poly1305_ietf_NPUBBYTES;
        size_t max_enc = plain_sz + crypto_aead_chacha20poly1305_ietf_ABYTES;
        size_t total   = 1 + NONCE_WIRE + max_enc;
        if (enc_buf_.size() < total) enc_buf_.resize(total);

        enc_buf_[0] = WFB_PACKET_DATA;
        memcpy(enc_buf_.data() + 1, nonce, NONCE_WIRE); // write nonce on wire

        unsigned long long clen = 0;
        // Additional data = {packet_type, stream_id} — binds cipher to this stream.
        const uint8_t ad[2] = { WFB_PACKET_DATA, cfg_.stream_id };
        int rc = crypto_aead_chacha20poly1305_ietf_encrypt(
                     enc_buf_.data() + 1 + NONCE_WIRE, &clen,
                     plain.data(), plain_sz,
                     ad, sizeof(ad),
                     nullptr,
                     nonce,
                     session_key_);
        if (rc != 0) { std::cerr << "[TX] encrypt fail\n"; return; }

        size_t wire_len = 1 + NONCE_WIRE + clen;

        // Build full frame: prefix (radiotap+80211) + wfb_payload
        std::vector<uint8_t> frame;
        frame.reserve(frame_prefix_.size() + wire_len);
        frame.insert(frame.end(), frame_prefix_.begin(), frame_prefix_.end());
        frame.insert(frame.end(), enc_buf_.begin(), enc_buf_.begin() + wire_len);

        for (const auto &inj : injectors_) inj->inject(frame.data(), frame.size());
    }

    // ── Session packet ───────────────────────────────────────────────────────

    void send_session()
    {
        SessionBody body = {};
        body.fec_type = 1; // zfec
        body.fec_k    = static_cast<uint8_t>(cfg_.fec_k);
        body.fec_n    = static_cast<uint8_t>(cfg_.fec_n);
        body.caps     = WFB_CAP_FRAME_AWARE;
        body.epoch    = htole64(now_us());

        // Nonce for crypto_box_easy = htole64(epoch), padded to 24 bytes.
        uint8_t nonce[crypto_box_NONCEBYTES] = {};
        memcpy(nonce, &body.epoch, 8);

        // Wire layout: [WFB_PACKET_SESSION(1)] [nonce(8)] [box_ciphertext]
        static constexpr size_t NONCE_WIRE = 8; // we only put 8 bytes on wire
        size_t box_len = sizeof(body) + crypto_box_MACBYTES;
        std::vector<uint8_t> wire(1 + NONCE_WIRE + box_len);

        wire[0] = WFB_PACKET_SESSION;
        memcpy(wire.data() + 1, &body.epoch, NONCE_WIRE); // epoch as nonce on wire

        if (crypto_box_easy(wire.data() + 1 + NONCE_WIRE,
                            reinterpret_cast<const uint8_t*>(&body), sizeof(body),
                            nonce, rx_pk_, tx_sk_) != 0) {
            std::cerr << "[TX] session encrypt fail\n";
            return;
        }

        std::vector<uint8_t> frame;
        frame.reserve(frame_prefix_.size() + wire.size());
        frame.insert(frame.end(), frame_prefix_.begin(), frame_prefix_.end());
        frame.insert(frame.end(), wire.begin(), wire.end());

        for (const auto &inj : injectors_) inj->inject(frame.data(), frame.size());
    }

    // ── Members ─────────────────────────────────────────────────────────────

    Config cfg_;
    std::vector<std::unique_ptr<RawInjector>> injectors_;
    FecEncoder fec_;

    // Keys
    uint8_t tx_pk_[crypto_box_PUBLICKEYBYTES];
    uint8_t tx_sk_[crypto_box_SECRETKEYBYTES];
    uint8_t rx_pk_[crypto_box_PUBLICKEYBYTES];
    uint8_t session_key_[crypto_box_BEFORENMBYTES]; // symmetric AEAD key

    // Static frame prefix (radiotap + 802.11 header)
    std::vector<uint8_t> frame_prefix_;

    // FEC block state
    uint64_t block_idx_     = 0;
    int      block_fill_    = 0;  // data shards added to current block
    size_t   block_size_cur_= 0;  // max payload length seen in current block
    uint64_t block_start_us_= 0;
    uint64_t last_session_us_= 0;

    // Per-block shard buffers
    std::vector<std::vector<uint8_t>> data_shards_;    // [k][MAX_PAYLOAD_SIZE]
    std::vector<std::vector<uint8_t>> parity_shards_;  // [n-k][sc_sz + MAX_PAYLOAD_SIZE]
    std::vector<uint16_t>             data_sizes_;      // original len per data shard
    std::vector<uint8_t*>             data_ptrs_;       // into data_shards_[i].data()
    std::vector<uint8_t*>             parity_ptrs_;     // into parity_shards_[i].data()+sc_sz

    // Scratch encryption buffer
    std::vector<uint8_t> enc_buf_;
};

// ---------------------------------------------------------------------------
// UDP input
// ---------------------------------------------------------------------------

static int open_udp_input(int port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) die("socket(UDP)");

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    int rcvbuf = 2 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    sockaddr_in sa = {};
    sa.sin_family      = AF_INET;
    sa.sin_port        = htons(static_cast<uint16_t>(port));
    sa.sin_addr.s_addr = INADDR_ANY;
    if (bind(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) < 0)
        die("bind(UDP)");
    return fd;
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
        "  -k K              FEC data shards   (default " << DEFAULT_FEC_K << ")\n"
        "  -n N              FEC total shards  (default " << DEFAULT_FEC_N << ")\n"
        "  -u PORT           UDP listen port   (default 5602)\n"
        "  -p STREAM_ID      Radio stream id   (default 1, range 1-255)\n"
        "  -K TX_KEY         TX keypair file   (default tx.key)\n"
        "  -P RX_KEY         RX public key     (default rx.key)\n"
        "  -M MCS            MCS index         (default 1)\n"
        "  -G short|long     Guard interval    (default long)\n"
        "  -S                Enable STBC\n"
        "  -L                Enable LDPC\n"
        "  -B 20|40          Channel BW MHz    (default 20)\n"
        "  --h265            Input is H.265 RTP\n"
        "  --fec-timeout MS  Fallback flush ms (default 50, 0=frame-only)\n"
        "  --session-interval MS  Session refresh ms (default 1000)\n";
}

int main(int argc, char **argv)
{
    FrameAwareTx::Config cfg;
    std::vector<std::string> ifaces;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto nxt = [&]() -> const char* {
            if (i + 1 >= argc) { std::cerr << "Missing arg for " << a << "\n"; exit(1); }
            return argv[++i];
        };
        if      (a == "-k") cfg.fec_k = atoi(nxt());
        else if (a == "-n") cfg.fec_n = atoi(nxt());
        else if (a == "-u") cfg.udp_port = atoi(nxt());
        else if (a == "-p") cfg.stream_id = static_cast<uint8_t>(atoi(nxt()));
        else if (a == "-K") cfg.tx_key_path = nxt();
        else if (a == "-P") cfg.rx_key_path = nxt();
        else if (a == "-M") cfg.radio.mcs_index = static_cast<uint8_t>(atoi(nxt()));
        else if (a == "-G") cfg.radio.short_gi = (std::string(nxt()) == "short");
        else if (a == "-S") cfg.radio.stbc = true;
        else if (a == "-L") cfg.radio.ldpc = true;
        else if (a == "-B") cfg.radio.bw   = static_cast<uint8_t>(atoi(nxt()));
        else if (a == "--h265") cfg.is_h265 = true;
        else if (a == "--fec-timeout")
            cfg.fec_timeout_us = static_cast<uint64_t>(atoi(nxt())) * 1000ULL;
        else if (a == "--session-interval")
            cfg.session_interval_us = static_cast<uint64_t>(atoi(nxt())) * 1000ULL;
        else if (a[0] != '-') ifaces.push_back(a);
        else { std::cerr << "Unknown option: " << a << "\n"; usage(argv[0]); return 1; }
    }

    if (ifaces.empty()) { usage(argv[0]); return 1; }

    if (cfg.fec_k < 1 || cfg.fec_n < cfg.fec_k || cfg.fec_n > 255) {
        std::cerr << "[TX] Invalid FEC: k=" << cfg.fec_k << " n=" << cfg.fec_n << "\n";
        return 1;
    }

    std::signal(SIGINT,  sig_handler);
    std::signal(SIGTERM, sig_handler);

    std::vector<std::unique_ptr<RawInjector>> injectors;
    injectors.reserve(ifaces.size());
    for (const auto &iface : ifaces)
        injectors.push_back(std::make_unique<RawInjector>(iface));

    FrameAwareTx tx(cfg, std::move(injectors));

    int udp_fd = open_udp_input(cfg.udp_port);
    std::vector<uint8_t> buf(MAX_PAYLOAD_SIZE + 128);

    struct pollfd pfd = { udp_fd, POLLIN, 0 };

    std::cerr << "[TX] wfb_tx_fa ready: port=" << cfg.udp_port
              << " FEC=" << cfg.fec_k << "/" << cfg.fec_n
              << " ifaces=" << ifaces.size()
              << (cfg.is_h265 ? " H.265" : " H.264")
              << "\n";

    while (g_running) {
        int rc = poll(&pfd, 1, 1); // 1 ms timeout → tick() resolution
        if (rc < 0) { if (errno == EINTR) continue; die("poll"); }
        if (rc > 0 && (pfd.revents & POLLIN)) {
            ssize_t n = recv(udp_fd, buf.data(), buf.size(), 0);
            if (n > 0) tx.feed(buf.data(), static_cast<int>(n));
        }
        tx.tick();
    }

    close(udp_fd);
    std::cerr << "[TX] shutdown\n";
    return 0;
}
