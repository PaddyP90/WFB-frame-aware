// wifibroadcast.hpp — WFB-NG Frame-Aware Protocol Header
//
// Wire-format compatibility
// ─────────────────────────
// WFBDataHeader.frame_flags re-uses the byte that was reserved/zero in the
// original wfb-ng, so a stock wfb_rx can still decrypt and forward the
// stream — it just ignores that byte.
//
// SessionBody.caps is a new 4th byte appended after the original 3-byte body.
// Old receivers accept ciphertexts for bodies they don't fully understand, so
// they silently ignore the extra bytes — backward-compatible.
//
// Encryption model (matching original wfb-ng)
// ────────────────────────────────────────────
//  • A 32-byte symmetric session key K is derived once:
//      K = crypto_box_beforenm(rx_pk, tx_sk)
//    and cached for the lifetime of a session.
//  • Data packets are encrypted with crypto_aead_chacha20poly1305_ietf
//    using K and an 8-byte per-packet nonce = htole64(block_idx).
//    The nonce is written UNENCRYPTED as the first 8 bytes of each data
//    packet so the receiver can determine the nonce without first knowing
//    the plaintext header.
//  • Session packets are encrypted with crypto_box_easy(tx_sk, rx_pk)
//    using a nonce = htole64(epoch).  The epoch is written unencrypted
//    in the first 8 bytes of the session packet body.
//
// DataSizeSidecar
// ────────────────
// Knowing the exact original payload length of each data shard is needed
// when that shard must be recovered by FEC, because the data is zero-padded
// to block_size inside the FEC matrix.  The TX writes a sidecar table
// (k × uint16_t) into the FIRST parity shard's payload, before the parity
// data itself.  The RX reads this sidecar to recover data_size for any
// FEC-reconstructed data shard.
//
// Original protocol © Vasily Evseenko, GPLv3.
// Frame-aware extensions: same licence.

#pragma once

#include <cstdint>
#include <cstring>
#include <arpa/inet.h>   // ntohs / htons / ntohl

// ---------------------------------------------------------------------------
// Radio / 802.11 constants
// ---------------------------------------------------------------------------

// Maximum injected wifi frame size (payload = WIFI_MTU − all headers).
// rtl8812eu hard limit is 4045 B.  Conservative default used here.
static constexpr int WIFI_MTU         = 4045;
// Maximum UDP payload size we accept as input.
static constexpr int MAX_PAYLOAD_SIZE = 3993;
// Default FEC parameters.
static constexpr int DEFAULT_FEC_K    = 8;
static constexpr int DEFAULT_FEC_N    = 12;

// ---------------------------------------------------------------------------
// Packed wire structs
// ---------------------------------------------------------------------------
#pragma pack(push, 1)

// Radiotap injection header — TX flags + MCS field.
// present bitmap: bit 1 (TX flags) | bit 19 (MCS).
// Alignment rules (radiotap spec §2.5):
//   TX flags  @ byte  4 (uint8, no alignment needed)
//   pad       @ bytes 5-7 to reach byte 8
//   MCS       @ bytes 8-10 (three uint8 fields, no alignment needed)
struct RadiotapHeader {
    uint8_t  it_version;   // 0
    uint8_t  it_pad;       // 0
    uint16_t it_len;       // total header length (LE) = 11 bytes
    uint32_t it_present;   // (1u<<1)|(1u<<19)
    uint8_t  tx_flags;     // 0x08 = NOACK
    uint8_t  _pad[3];      // alignment
    uint8_t  mcs_known;    // bitmask: BW(0x01)|MCS(0x02)|GI(0x04)|STBC(0x08)|FEC(0x10)
    uint8_t  mcs_flags;    // BW40(0x01)|SGI(0x04)|STBC(0x08)|LDPC(0x10)
    uint8_t  mcs_index;    // 0-31
};
static_assert(sizeof(RadiotapHeader) == 15, "RadiotapHeader must be 15 bytes");

// IEEE 802.11 data frame header (no QoS, no HT-Control).
struct Ieee80211Header {
    uint8_t  frame_control[2]; // 0x08, 0x00
    uint8_t  duration[2];      // 0x00, 0x00
    uint8_t  addr1[6];         // receiver  = ff:ff:ff:ff:ff:ff (broadcast)
    uint8_t  addr2[6];         // transmitter = 57:42:<link_id[3]>:<stream_id>
    uint8_t  addr3[6];         // BSSID = same as addr2
    uint8_t  seq_ctrl[2];      // 0x00, 0x00
};
static_assert(sizeof(Ieee80211Header) == 24, "Ieee80211Header must be 24 bytes");

// WFB packet-type byte — first byte of every WFB wifi payload.
static constexpr uint8_t WFB_PACKET_SESSION  = 1;
static constexpr uint8_t WFB_PACKET_DATA     = 2;
static constexpr uint8_t WFB_PACKET_FEC_ONLY = 3;

// Session packet capability flags.
static constexpr uint8_t WFB_CAP_FRAME_AWARE = 0x01;

// Session packet body — plaintext inside crypto_box_easy envelope.
// Wire layout of session packet:
//   [WFB_PACKET_SESSION (1B)]
//   [nonce = htole64(epoch) (8B)]           ← unencrypted
//   [crypto_box_easy ciphertext             ← encrypted + authenticated
//       containing SessionBody (12B)
//       + crypto_box_MACBYTES (16B) tag]
struct SessionBody {
    uint8_t  fec_type;  // 1 = zfec
    uint8_t  fec_k;
    uint8_t  fec_n;
    uint8_t  caps;      // WFB_CAP_FRAME_AWARE | … (new; ignored by old RX)
    uint64_t epoch;     // monotonic µs — uniquely identifies this session
};
static_assert(sizeof(SessionBody) == 12, "SessionBody must be 12 bytes");

// frame_flags bits in WFBDataHeader (re-uses old reserved byte).
static constexpr uint8_t FRAME_FLAG_NONE         = 0x00;
static constexpr uint8_t FRAME_FLAG_IS_VIDEO      = 0x01; // RTP video packet
static constexpr uint8_t FRAME_FLAG_FRAME_END     = 0x02; // RTP marker bit set
static constexpr uint8_t FRAME_FLAG_KEYFRAME      = 0x04; // IDR / SPS / PPS
static constexpr uint8_t FRAME_FLAG_FEC_BLOCK_END = 0x08; // last data shard in block
static constexpr uint8_t FRAME_FLAG_H265          = 0x10; // H.265 stream
static constexpr uint8_t FRAME_FLAG_PARITY_SC     = 0x20; // parity[0] carries sidecar

// Data packet wire layout:
//   [WFB_PACKET_DATA (1B)]
//   [nonce = htole64(block_idx) (8B)]       ← unencrypted
//   [crypto_aead_chacha20poly1305_ietf ciphertext
//       containing WFBDataHeader (12B) + payload (data_size B, zero-padded to bs)
//       + ABYTES (16B) tag]
struct WFBDataHeader {
    uint64_t block_idx;     // FEC block index, monotonically increasing (LE)
    uint8_t  fragment_idx;  // 0..k-1 = data shard, k..n-1 = parity shard
    uint8_t  frame_flags;   // FRAME_FLAG_* bitmask (was reserved=0 in stock wfb-ng)
    uint16_t data_size;     // original payload bytes for data shards; bs for parity
};
static_assert(sizeof(WFBDataHeader) == 12, "WFBDataHeader must be 12 bytes");

#pragma pack(pop)

// ---------------------------------------------------------------------------
// DataSizeSidecar helpers
//
// The first parity shard (fragment_idx == fec_k) carries a sidecar table so
// the receiver can recover the original payload lengths of FEC-reconstructed
// data shards.  The sidecar is prepended to the parity data in the encrypted
// plaintext:
//
//   plaintext = WFBDataHeader (12B)
//             + uint16_t sizes[fec_k]        ← sidecar (present only in parity[0])
//             + parity_bytes[block_size]
//
// For all other parity shards (fragment_idx > fec_k):
//   plaintext = WFBDataHeader (12B) + parity_bytes[block_size]
// ---------------------------------------------------------------------------

static inline size_t sidecar_bytes(int fec_k) {
    return static_cast<size_t>(fec_k) * sizeof(uint16_t);
}

// Write sidecar into a pre-allocated buffer of sidecar_bytes(fec_k).
static inline void sidecar_write(uint8_t *dst, const uint16_t *sizes, int fec_k) {
    for (int i = 0; i < fec_k; ++i) {
        uint16_t v = htole16(sizes[i]);
        memcpy(dst + i * 2, &v, 2);
    }
}

// Read sidecar back.
static inline void sidecar_read(const uint8_t *src, uint16_t *sizes, int fec_k) {
    for (int i = 0; i < fec_k; ++i) {
        uint16_t v;
        memcpy(&v, src + i * 2, 2);
        sizes[i] = le16toh(v);
    }
}

// ---------------------------------------------------------------------------
// RTP header (RFC 3550) — inspected only, never modified.
// ---------------------------------------------------------------------------
#pragma pack(push, 1)
struct RtpHeader {
    uint8_t  cc_v_p_x;  // [7:6]=V(2) [5]=P [4]=X [3:0]=CC
    uint8_t  m_pt;      // [7]=M(marker) [6:0]=PT(payload type)
    uint16_t seq;       // sequence number (network byte order)
    uint32_t timestamp; // (network byte order)
    uint32_t ssrc;      // (network byte order)
    // CSRC list: CC × 4 bytes follow
    // Optional extension: 4-byte ext hdr + length × 4 bytes
};
static_assert(sizeof(RtpHeader) == 12, "RtpHeader must be 12 bytes");
#pragma pack(pop)

static inline bool    rtp_marker(const RtpHeader &h) { return (h.m_pt    & 0x80) != 0; }
static inline uint8_t rtp_pt    (const RtpHeader &h) { return  h.m_pt    & 0x7f; }
static inline int     rtp_cc    (const RtpHeader &h) { return  h.cc_v_p_x & 0x0f; }
static inline bool    rtp_has_ext(const RtpHeader &h){ return (h.cc_v_p_x & 0x10) != 0; }

// ---------------------------------------------------------------------------
// H.264 / H.265 NAL type constants
// ---------------------------------------------------------------------------

// H.264 (RFC 6184)
static constexpr uint8_t H264_NAL_MASK  = 0x1f; // nal_unit_type field
static constexpr uint8_t H264_NAL_IDR   = 5;
static constexpr uint8_t H264_NAL_SPS   = 7;
static constexpr uint8_t H264_NAL_PPS   = 8;
static constexpr uint8_t H264_NAL_STAPA = 24;
static constexpr uint8_t H264_NAL_FUA   = 28;
static constexpr uint8_t H264_FU_S_BIT  = 0x80; // FU header start-of-fragment

// H.265 (RFC 7798) — NAL type occupies bits [9:3] of the 2-byte NAL header,
// i.e. (byte0 >> 1) & 0x3f.
static constexpr uint8_t H265_NAL_IDR_W_RADL = 19;
static constexpr uint8_t H265_NAL_IDR_N_LP   = 20;
static constexpr uint8_t H265_NAL_VPS        = 32;
static constexpr uint8_t H265_NAL_SPS        = 33;
static constexpr uint8_t H265_NAL_PPS        = 34;
static constexpr uint8_t H265_NAL_FU         = 49;
static constexpr uint8_t H265_FU_S_BIT       = 0x80; // FU header start-of-fragment

static inline uint8_t h265_nal_type(const uint8_t *two_byte_nal_hdr) {
    return (two_byte_nal_hdr[0] >> 1) & 0x3f;
}

// ---------------------------------------------------------------------------
// inspect_rtp_flags()
//
// Reads the RTP header and peeks into the H.264/H.265 NAL unit to classify
// the packet.  Returns a FRAME_FLAG_* bitmask.
//
// buf / len = the full UDP datagram (RTP fixed header + payload).
// is_h265   = true for H.265/HEVC streams.
// ---------------------------------------------------------------------------
static inline uint8_t inspect_rtp_flags(const uint8_t *buf, int len, bool is_h265)
{
    if (len < static_cast<int>(sizeof(RtpHeader))) return FRAME_FLAG_NONE;

    const RtpHeader &rtp = *reinterpret_cast<const RtpHeader *>(buf);
    uint8_t flags = FRAME_FLAG_IS_VIDEO;
    if (is_h265)          flags |= FRAME_FLAG_H265;
    if (rtp_marker(rtp))  flags |= FRAME_FLAG_FRAME_END;

    // Compute the offset of the RTP payload (past fixed header + CSRC + extension).
    int offset = 12 + 4 * rtp_cc(rtp);
    if (rtp_has_ext(rtp)) {
        // Two-byte profile, then two-byte length in 32-bit words.
        if (len < offset + 4) return flags; // truncated, can't read extension
        uint16_t ext_len_words;
        memcpy(&ext_len_words, buf + offset + 2, 2);
        offset += 4 + 4 * static_cast<int>(ntohs(ext_len_words));
    }
    if (offset >= len) return flags; // header only, no payload

    const uint8_t *p  = buf + offset;
    int            pl = len - offset;

    if (!is_h265) {
        // ─── H.264 ────────────────────────────────────────────────────────
        uint8_t nal_type = p[0] & H264_NAL_MASK;

        if (nal_type == H264_NAL_IDR ||
            nal_type == H264_NAL_SPS ||
            nal_type == H264_NAL_PPS) {
            flags |= FRAME_FLAG_KEYFRAME;

        } else if (nal_type == H264_NAL_FUA && pl >= 2) {
            // FU-A: byte[0]=FU indicator, byte[1]=FU header
            bool    s_bit   = (p[1] & H264_FU_S_BIT) != 0;
            uint8_t fu_type =  p[1] & H264_NAL_MASK;
            if (s_bit && fu_type == H264_NAL_IDR)
                flags |= FRAME_FLAG_KEYFRAME;

        } else if (nal_type == H264_NAL_STAPA && pl >= 3) {
            // STAP-A: byte[0]=STAP-A hdr, byte[1:2]=size (BE), byte[3...]=first NAL
            uint16_t sz;
            memcpy(&sz, p + 1, 2);
            sz = ntohs(sz);
            if (sz >= 1 && pl >= 3 + static_cast<int>(sz)) {
                uint8_t inner = p[3] & H264_NAL_MASK;
                if (inner == H264_NAL_IDR ||
                    inner == H264_NAL_SPS ||
                    inner == H264_NAL_PPS)
                    flags |= FRAME_FLAG_KEYFRAME;
            }
        }

    } else {
        // ─── H.265 ────────────────────────────────────────────────────────
        if (pl < 2) return flags;
        uint8_t nal_type = h265_nal_type(p);

        if (nal_type == H265_NAL_IDR_W_RADL ||
            nal_type == H265_NAL_IDR_N_LP   ||
            nal_type == H265_NAL_VPS         ||
            nal_type == H265_NAL_SPS         ||
            nal_type == H265_NAL_PPS) {
            flags |= FRAME_FLAG_KEYFRAME;

        } else if (nal_type == H265_NAL_FU && pl >= 4) {
            // FU header is byte[2]: [S][E][ForbiddenZero][6-bit NAL type]
            bool    s_bit   = (p[2] & H265_FU_S_BIT) != 0;
            uint8_t fu_type =  p[2] & 0x3f;
            if (s_bit && (fu_type == H265_NAL_IDR_W_RADL ||
                          fu_type == H265_NAL_IDR_N_LP))
                flags |= FRAME_FLAG_KEYFRAME;
        }
    }

    return flags;
}
