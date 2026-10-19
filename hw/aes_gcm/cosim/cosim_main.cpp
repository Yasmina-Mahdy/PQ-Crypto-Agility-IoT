// cosim_main.cpp - run the real hal/aes_gcm_hw.c against the RTL.
//
// The HAL is compiled with -DAES_GCM_HW_SIM, which routes its register
// accesses to aes_gcm_sim_read/write below. Those drive AXI4-Lite
// transactions on the Verilator model of gcm_axi_v1_0_S00_AXI, with a
// configurable number of idle cycles before each access (CPU/interconnect
// latency model).
//
// Usage: Vgcm_axi_v1_0_S00_AXI <vectors_enc.hex> [lat] [seed] [rand]
//   lat  : idle cycles before each register access (default 0)
//   rand : 1 = uniform random gap in [0, lat]
// Expected values come from the vector file (pyca/cryptography oracle).
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <algorithm>
#include <fstream>
#include <random>
#include <string>
#include <vector>
#include "Vgcm_axi_v1_0_S00_AXI.h"
#include "verilated.h"

extern "C" {
#include "hal.h"
#include "aes_gcm_dma.h"
}

static Vgcm_axi_v1_0_S00_AXI *dut;
static uint64_t cycles;
static int g_lat, g_rand;
static std::mt19937 rng;

// AXI DMA 7.1 simple-mode model (register behaviour as checked against the
// real IP in tb_dma.v): MM2S reads SA..SA+LENGTH into s_axis, S2MM writes
// m_axis into DA until tlast. Buffer = fake physical memory above 4 GB.
static const uint64_t SIM_PHYS = 0x0000000800000000ull;
static std::vector<uint8_t> g_mem(1 << 16);
struct DmaCh { uint32_t cr, sr = 1, lo, hi, len; bool active; uint64_t addr; uint32_t left; };
static DmaCh mm2s, s2mm;
static bool g_dma_on;
static int g_dma_stall_pct;

static void dma_pre() {
    bool give = mm2s.active && (int)(rng() % 100) >= g_dma_stall_pct;
    dut->s_axis_tvalid = give;
    if (give) {
        size_t o = (size_t)(mm2s.addr - SIM_PHYS);
        for (int w = 0; w < 4; w++) {
            uint32_t x = 0;
            for (int k = 0; k < 4; k++) x |= (uint32_t)g_mem[o + 4 * w + k] << (8 * k);
            dut->s_axis_tdata[w] = x;
        }
        dut->s_axis_tlast = mm2s.left <= 16;
    }
    dut->m_axis_tready = s2mm.active && (int)(rng() % 100) >= g_dma_stall_pct;
}

static void dma_post(bool in_hs, bool out_hs, const uint8_t *lanes, bool last) {
    if (in_hs) {
        mm2s.addr += 16; mm2s.left = mm2s.left > 16 ? mm2s.left - 16 : 0;
        if (!mm2s.left) { mm2s.active = false; mm2s.sr |= (1u << 12) | (1u << 1); }
    }
    if (out_hs) {
        size_t o = (size_t)(s2mm.addr - SIM_PHYS);
        uint32_t n = s2mm.left < 16 ? s2mm.left : 16;
        memcpy(&g_mem[o], lanes, n);
        s2mm.addr += 16; s2mm.left -= n;
        if (last) { s2mm.active = false; s2mm.sr |= (1u << 12) | (1u << 1); }
        else if (!s2mm.left) { s2mm.active = false; s2mm.sr |= (1u << 4); }  // DMAIntErr: no tlast
    }
}

static void tick() {
    if (g_dma_on) dma_pre();
    dut->S_AXI_ACLK = 0; dut->eval();
    bool in_hs = false, out_hs = false, last = false; uint8_t lanes[16];
    if (g_dma_on) {
        in_hs  = dut->s_axis_tvalid && dut->s_axis_tready;
        out_hs = dut->m_axis_tvalid && dut->m_axis_tready;
        last   = dut->m_axis_tlast;
        for (int i = 0; i < 16; i++) lanes[i] = (uint8_t)(dut->m_axis_tdata[i / 4] >> (8 * (i % 4)));
    }
    dut->S_AXI_ACLK = 1; dut->eval();
    cycles++;
    if (g_dma_on) dma_post(in_hs, out_hs, lanes, last);
}

extern "C" int aes_gcm_sim_dma_buffer(uint8_t **virt, uint64_t *phys, size_t *size) {
    *virt = g_mem.data(); *phys = SIM_PHYS; *size = g_mem.size(); return 0;
}
extern "C" void aes_gcm_sim_dma_write(uint32_t off, uint32_t v);
extern "C" uint32_t aes_gcm_sim_dma_read(uint32_t off);

static void gap() {
    int g = g_rand ? (int)(rng() % (unsigned)(g_lat + 1)) : g_lat;
    for (int i = 0; i < g; i++) tick();
}

static void dma_reg_access() { gap(); for (int i = 0; i < 3; i++) tick(); }

extern "C" void aes_gcm_sim_dma_write(uint32_t off, uint32_t v) {
    dma_reg_access();
    DmaCh &c = off >= 0x30 ? s2mm : mm2s;
    switch (off >= 0x30 ? off - 0x30 : off) {
    case 0x00:
        if (v & 4u) { mm2s = DmaCh(); s2mm = DmaCh(); break; }   // soft reset
        c.cr = v; if (v & 1u) c.sr &= ~1u; else c.sr |= 1u; break;
    case 0x04: c.sr &= ~(v & (7u << 12)); break;                  // W1C IRQ bits
    case 0x18: c.lo = v; break;                                    // SA / DA
    case 0x1C: c.hi = v; break;                                    // *_MSB
    case 0x28:                                                     // LENGTH: start
        c.len = v;
        if ((c.cr & 1u) && v) {
            c.addr = ((uint64_t)c.hi << 32) | c.lo; c.left = v; c.active = true; c.sr &= ~2u;
            if (c.addr < SIM_PHYS || c.addr + v > SIM_PHYS + g_mem.size()) { c.active = false; c.sr |= (1u << 6); }
        }
        break;
    }
}

extern "C" uint32_t aes_gcm_sim_dma_read(uint32_t off) {
    dma_reg_access();
    DmaCh &c = off >= 0x30 ? s2mm : mm2s;
    switch (off >= 0x30 ? off - 0x30 : off) {
    case 0x00: return c.cr;
    case 0x04: return c.sr;
    case 0x28: return c.len;
    }
    return 0;
}

// A handshake completes on the edge where VALID and READY are both high
// before the edge.
extern "C" void aes_gcm_sim_write(uint32_t off, uint32_t v) {
    gap();
    dut->S_AXI_AWADDR = off; dut->S_AXI_AWVALID = 1;
    dut->S_AXI_WDATA = v; dut->S_AXI_WSTRB = 0xF; dut->S_AXI_WVALID = 1;
    dut->S_AXI_BREADY = 1; dut->eval();
    bool hs;
    do { hs = dut->S_AXI_AWREADY && dut->S_AXI_WREADY; tick(); } while (!hs);
    dut->S_AXI_AWVALID = 0; dut->S_AXI_WVALID = 0; dut->eval();
    do { hs = dut->S_AXI_BVALID; tick(); } while (!hs);
    dut->S_AXI_BREADY = 0; dut->eval();
}

extern "C" uint32_t aes_gcm_sim_read(uint32_t off) {
    gap();
    dut->S_AXI_ARADDR = off; dut->S_AXI_ARVALID = 1; dut->S_AXI_RREADY = 1; dut->eval();
    bool hs;
    do { hs = dut->S_AXI_ARREADY; tick(); } while (!hs);
    dut->S_AXI_ARVALID = 0; dut->eval();
    uint32_t d = 0;
    do { hs = dut->S_AXI_RVALID; d = dut->S_AXI_RDATA; tick(); } while (!hs);
    dut->S_AXI_RREADY = 0; dut->eval();
    return d;
}

struct Vec { uint8_t key[32], iv[12], pt[16], ct[16], tag[16]; };

static std::vector<uint8_t> unhex(const std::string &h) {
    std::vector<uint8_t> b;
    if (h == "-") return b;
    for (size_t i = 0; i + 1 < h.size(); i += 2) b.push_back((uint8_t)std::stoul(h.substr(i, 2), nullptr, 16));
    return b;
}

static int n_pass, n_fail;
static void check(bool ok, int idx, const char *what, const char *detail = "");

// SOURCE KEY IV AAD PT CT TAG EXPECT, one per line (import_kat.py)
static void run_var(const char *path) {
    std::ifstream f(path);
    int idx = 0, nvalid = 0, ninvalid = 0;
    size_t max_aad = 0, max_pt = 0;
    for (std::string line; std::getline(f, line); idx++) {
        char src[128], k[80], iv[40], aad[4096], pt[16384], ct[16384], tag[40], exp[16];
        if (sscanf(line.c_str(), "%127s %79s %39s %4095s %16383s %16383s %39s %15s",
                   src, k, iv, aad, pt, ct, tag, exp) != 8) { idx--; continue; }
        auto K = unhex(k), IV = unhex(iv), A = unhex(aad), P = unhex(pt), C = unhex(ct), T = unhex(tag);
        bool valid = !strcmp(exp, "valid");
        max_aad = std::max(max_aad, A.size()); max_pt = std::max(max_pt, C.size());
        session_ctx_t ctx; memset(&ctx, 0, sizeof ctx);
        ctx.backend = BACKEND_HW;
        memcpy(ctx.aes_key_enc, K.data(), 32); memcpy(ctx.iv_seed_enc, IV.data(), 12);
        memcpy(ctx.aes_key_dec, K.data(), 32); memcpy(ctx.iv_seed_dec, IV.data(), 12);
        const uint8_t *ad = A.empty() ? nullptr : A.data();

        std::vector<uint8_t> in(C); in.insert(in.end(), T.begin(), T.end());
        std::vector<uint8_t> out(C.size() + 16, 0x5A);
        size_t olen = 0;
        char what[200];
        if (valid) {
            nvalid++;
            std::vector<uint8_t> enc(P.size() + 16);
            int r = hal_aes_gcm_hw_encrypt(&ctx, P.empty() ? nullptr : P.data(), P.size(), ad, A.size(), enc.data(), &olen);
            bool ct_ok = r == CRYPTO_OK && olen == P.size() + 16 && !memcmp(enc.data(), C.data(), C.size());
            bool tag_ok = r == CRYPTO_OK && !memcmp(enc.data() + P.size(), T.data(), 16);
            snprintf(what, sizeof what, "%s encrypt (AAD %zu B, PT %zu B)%s%s", src, A.size(), P.size(),
                     ct_ok ? "" : " CT", tag_ok ? "" : " TAG");
            check(ct_ok && tag_ok, idx, what);
            r = hal_aes_gcm_hw_decrypt(&ctx, in.data(), in.size(), ad, A.size(), out.data(), &olen);
            snprintf(what, sizeof what, "%s decrypt ret=%d", src, r);
            check(r == CRYPTO_OK && olen == P.size() && !memcmp(out.data(), P.data(), P.size()), idx, what);
        } else {
            ninvalid++;
            int r = hal_aes_gcm_hw_decrypt(&ctx, in.data(), in.size(), ad, A.size(), out.data(), &olen);
            bool wiped = true; for (size_t i = 0; i < C.size(); i++) wiped &= (out[i] == 0);
            snprintf(what, sizeof what, "%s invalid tag must be rejected ret=%d wiped=%d", src, r, wiped);
            check(r == CRYPTO_ERR_AUTH && wiped && ctx.seq_num_dec == 0, idx, what);
        }
    }
    printf("  var vectors: %d (%d valid, %d invalid), max AAD %zu B, max msg %zu B\n",
           nvalid + ninvalid, nvalid, ninvalid, max_aad, max_pt);
}

static void hex2bin(const std::string &h, size_t pos, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) out[i] = (uint8_t)std::stoul(h.substr(pos + 2 * i, 2), nullptr, 16);
}

static void check(bool ok, int idx, const char *what, const char *detail) {
    if (ok) n_pass++; else { n_fail++; printf("  FAIL v%02d %s %s\n", idx, what, detail); }
}

// which 32-bit words differ, e.g. "CT words 0,1 wrong"
static std::string word_diff(const char *name, const uint8_t *got, const uint8_t *exp) {
    std::string s;
    for (int w = 0; w < 4; w++)
        if (memcmp(got + 4 * w, exp + 4 * w, 4)) s += (s.empty() ? "" : ",") + std::to_string(w);
    return s.empty() ? "" : std::string(name) + " words " + s + " wrong";
}

// ---------------------------------------------------------------- stream mode
// Models what a DMA engine does: AXI-Lite setup, then AXIS beats in (AAD
// then message, each padded to 16 B, lane i = byte i) and out (result
// blocks, zero-padded, full tkeep, then the tag beat with tlast).
static const uint32_t R_KEY0 = 0x00, R_NONCE0 = 0x30, R_NONCE3 = 0x3C, R_CTRL = 0x40,
                      R_STATUS = 0x44, R_AADLEN = 0x6C, R_MSGLEN = 0x70;
static int g_in_gap_pct, g_out_stall_pct;   // random s_axis gaps / m_axis backpressure
static uint64_t g_stream_cycles;

static void put_be_words(uint32_t reg0, const uint8_t *b, int n) {
    for (int i = 0; i < n; i++, b += 4)
        aes_gcm_sim_write(reg0 + 4 * i, ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
                                        ((uint32_t)b[2] << 8) | b[3]);
}

static bool stream_gcm(const uint8_t *key, const uint8_t *iv, bool dec,
                       const std::vector<uint8_t> &aad, const std::vector<uint8_t> &msg,
                       std::vector<uint8_t> &out, uint8_t tag[16]) {
    put_be_words(R_KEY0, key, 8);
    put_be_words(R_NONCE0, iv, 3);
    aes_gcm_sim_write(R_NONCE3, 1);
    aes_gcm_sim_write(R_AADLEN, (uint32_t)aad.size());
    aes_gcm_sim_write(R_MSGLEN, (uint32_t)msg.size());
    aes_gcm_sim_write(R_CTRL, 1u | (dec ? 8u : 0u));     // INIT [| DECRYPT]
    aes_gcm_sim_write(R_CTRL, 0);
    for (int t = 0; aes_gcm_sim_read(R_STATUS) & 0x10; t++) if (t > 100000) return false;
    aes_gcm_sim_write(R_CTRL, 1u << 4);                  // STREAM
    aes_gcm_sim_write(R_CTRL, 0);

    // input beats
    std::vector<std::vector<uint8_t>> beats;
    for (const auto *v : {&aad, &msg})
        for (size_t o = 0; o < v->size(); o += 16) {
            std::vector<uint8_t> b(16, 0);
            memcpy(b.data(), v->data() + o, std::min<size_t>(16, v->size() - o));
            beats.push_back(b);
        }
    size_t bi = 0;
    out.clear();
    uint64_t c0 = cycles;
    for (uint64_t guard = 0; guard < 2000000; guard++) {
        bool give = bi < beats.size() && (int)(rng() % 100) >= g_in_gap_pct;
        dut->s_axis_tvalid = give;
        if (give) {
            for (int w = 0; w < 4; w++) {
                uint32_t x = 0;
                for (int k = 0; k < 4; k++) x |= (uint32_t)beats[bi][4 * w + k] << (8 * k);
                dut->s_axis_tdata[w] = x;
            }
            dut->s_axis_tlast = (bi + 1 == beats.size());
        }
        dut->m_axis_tready = (int)(rng() % 100) >= g_out_stall_pct;
        dut->eval();
        bool in_hs = dut->s_axis_tvalid && dut->s_axis_tready;
        bool out_hs = dut->m_axis_tvalid && dut->m_axis_tready;
        uint8_t lanes[16];
        if (out_hs)
            for (int i = 0; i < 16; i++) lanes[i] = (uint8_t)(dut->m_axis_tdata[i / 4] >> (8 * (i % 4)));
        bool last = out_hs && dut->m_axis_tlast;
        uint32_t keep = dut->m_axis_tkeep;
        tick();
        if (in_hs) bi++;
        if (out_hs) {
            if (last) {
                memcpy(tag, lanes, 16);
                dut->s_axis_tvalid = 0; dut->m_axis_tready = 0; dut->eval();
                g_stream_cycles += cycles - c0;
                return bi == beats.size();
            }
            if (keep != 0xFFFF) return false;          // AXI DMA S2MM needs full tkeep
            for (int i = 0; i < 16; i++) {            // padding beyond MSG_LEN must be zero
                if (out.size() < msg.size()) out.push_back(lanes[i]);
                else if (lanes[i] != 0) return false;
            }
        }
    }
    return false;
}

static void run_stream(const char *path) {
    std::ifstream f(path);
    int idx = 0, n = 0;
    for (std::string line; std::getline(f, line); idx++) {
        char src[128], k[80], iv[40], aad[4096], pt[16384], ct[16384], tag[40], exp[16];
        if (sscanf(line.c_str(), "%127s %79s %39s %4095s %16383s %16383s %39s %15s",
                   src, k, iv, aad, pt, ct, tag, exp) != 8) { idx--; continue; }
        auto K = unhex(k), IV = unhex(iv), A = unhex(aad), P = unhex(pt), C = unhex(ct), T = unhex(tag);
        bool valid = !strcmp(exp, "valid");
        std::vector<uint8_t> out; uint8_t t[16]; char what[200];
        n++;
        if (valid) {
            bool ok = stream_gcm(K.data(), IV.data(), false, A, P, out, t);
            snprintf(what, sizeof what, "%s stream encrypt%s%s", src,
                     out == C ? "" : " CT", memcmp(t, T.data(), 16) ? " TAG" : "");
            check(ok && out == C && !memcmp(t, T.data(), 16), idx, what);
        }
        bool ok = stream_gcm(K.data(), IV.data(), true, A, C, out, t);
        bool tag_match = !memcmp(t, T.data(), 16);
        snprintf(what, sizeof what, "%s stream decrypt (%s)", src, exp);
        check(ok && (valid ? (out == P && tag_match) : !tag_match), idx, what);
    }
    printf("  stream vectors: %d, in-gap %d%%, out-stall %d%%\n", n, g_in_gap_pct, g_out_stall_pct);
}

// Real hal/aes_gcm_dma.c on all variable-length vectors.
static void run_dma_hal(const char *path) {
    std::ifstream f(path);
    int idx = 0, n = 0;
    g_dma_on = true;
    for (std::string line; std::getline(f, line); idx++) {
        char src[128], k[80], iv[40], aad[4096], pt[16384], ct[16384], tag[40], exp[16];
        if (sscanf(line.c_str(), "%127s %79s %39s %4095s %16383s %16383s %39s %15s",
                   src, k, iv, aad, pt, ct, tag, exp) != 8) { idx--; continue; }
        auto K = unhex(k), IV = unhex(iv), A = unhex(aad), P = unhex(pt), C = unhex(ct), T = unhex(tag);
        bool valid = !strcmp(exp, "valid");
        session_ctx_t ctx; memset(&ctx, 0, sizeof ctx);
        memcpy(ctx.aes_key_enc, K.data(), 32); memcpy(ctx.iv_seed_enc, IV.data(), 12);
        memcpy(ctx.aes_key_dec, K.data(), 32); memcpy(ctx.iv_seed_dec, IV.data(), 12);
        const uint8_t *ad = A.empty() ? nullptr : A.data();
        std::vector<uint8_t> in(C); in.insert(in.end(), T.begin(), T.end());
        std::vector<uint8_t> out(C.size() + 16, 0x5A);
        size_t olen = 0; char what[200];
        n++;
        if (valid) {
            std::vector<uint8_t> enc(P.size() + 16);
            int r = hal_aes_gcm_dma_encrypt(&ctx, P.empty() ? nullptr : P.data(), P.size(), ad, A.size(), enc.data(), &olen);
            bool ok = r == CRYPTO_OK && olen == P.size() + 16 && !memcmp(enc.data(), C.data(), C.size()) &&
                      !memcmp(enc.data() + P.size(), T.data(), 16) && ctx.seq_num_enc == 1;
            snprintf(what, sizeof what, "%s DMA-HAL encrypt ret=%d", src, r);
            check(ok, idx, what);
            r = hal_aes_gcm_dma_decrypt(&ctx, in.data(), in.size(), ad, A.size(), out.data(), &olen);
            snprintf(what, sizeof what, "%s DMA-HAL decrypt ret=%d", src, r);
            check(r == CRYPTO_OK && olen == P.size() && !memcmp(out.data(), P.data(), P.size()) && ctx.seq_num_dec == 1, idx, what);
        } else {
            int r = hal_aes_gcm_dma_decrypt(&ctx, in.data(), in.size(), ad, A.size(), out.data(), &olen);
            bool untouched = true; for (auto b : out) untouched &= (b == 0x5A);
            snprintf(what, sizeof what, "%s DMA-HAL invalid tag ret=%d untouched=%d", src, r, untouched);
            check(r == CRYPTO_ERR_AUTH && untouched && ctx.seq_num_dec == 0, idx, what);
        }
    }
    // larger than the DMA buffer -> UNSUPPORTED, buffer untouched beyond its end
    {
        session_ctx_t ctx; memset(&ctx, 0, sizeof ctx);
        std::vector<uint8_t> big(g_mem.size(), 1), o(big.size() + 16); size_t l;
        check(hal_aes_gcm_dma_encrypt(&ctx, big.data(), big.size(), nullptr, 0, o.data(), &l) == CRYPTO_ERR_UNSUPPORTED,
              -1, "DMA-HAL request > buffer -> UNSUPPORTED");
    }
    g_dma_on = false;
    dut->s_axis_tvalid = 0; dut->m_axis_tready = 0; dut->eval();
    printf("  DMA-HAL vectors: %d, DMA stall %d%%\n", n, g_dma_stall_pct);
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    if (argc < 2) { fprintf(stderr, "usage: %s vectors.hex [lat] [seed] [rand]\n", argv[0]); return 2; }
    g_lat = argc > 2 ? atoi(argv[2]) : 0;
    unsigned seed = argc > 3 ? (unsigned)strtoul(argv[3], nullptr, 0) : 1;
    g_rand = argc > 4 ? atoi(argv[4]) : 0;
    rng.seed(seed);

    std::string vpath(argv[1]);
    bool var_mode = vpath.size() > 4 && vpath.substr(vpath.size() - 4) == ".txt";
    std::vector<Vec> vecs;
    std::ifstream f(argv[1]);
    for (std::string line; !var_mode && std::getline(f, line);) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (line.size() != 184) continue;
        Vec v;
        hex2bin(line, 0, v.key, 32); hex2bin(line, 64, v.iv, 12); hex2bin(line, 88, v.pt, 16);
        hex2bin(line, 120, v.ct, 16); hex2bin(line, 152, v.tag, 16);
        vecs.push_back(v);
    }
    printf("COSIM real hal/aes_gcm_hw.c vs RTL | vectors=%zu lat=%d rand=%d seed=%u\n",
           vecs.size(), g_lat, g_rand, seed);

    dut = new Vgcm_axi_v1_0_S00_AXI;
    dut->S_AXI_ARESETN = 0;
    for (int i = 0; i < 20; i++) tick();
    dut->S_AXI_ARESETN = 1;
    for (int i = 0; i < 5; i++) tick();

    if (var_mode) {
        run_var(argv[1]);
        g_in_gap_pct = g_rand ? 30 : 0; g_out_stall_pct = g_rand ? 30 : 0;
        run_stream(argv[1]);
        g_dma_stall_pct = g_rand ? 30 : 0;
        uint64_t c0 = cycles;
        run_dma_hal(argv[1]);
        printf("  DMA-HAL cycles total: %llu\n", (unsigned long long)(cycles - c0));
        printf("  stream cycles total: %llu\n", (unsigned long long)g_stream_cycles);
    }
    for (size_t i = 0; i < vecs.size() && !var_mode; i++) {
        const Vec &v = vecs[i];
        int idx = (int)i;
        session_ctx_t ctx; memset(&ctx, 0, sizeof ctx);
        ctx.backend = BACKEND_HW;
        memcpy(ctx.aes_key_enc, v.key, 32); memcpy(ctx.iv_seed_enc, v.iv, 12);
        memcpy(ctx.aes_key_dec, v.key, 32); memcpy(ctx.iv_seed_dec, v.iv, 12);

        // 1. encrypt vs oracle (seq 0 -> IV = iv_seed)
        uint8_t out[32]; size_t olen = 0;
        int r = hal_aes_gcm_hw_encrypt(&ctx, v.pt, 16, nullptr, 0, out, &olen);
        std::string d = word_diff("CT", out, v.ct) + " " + word_diff("TAG", out + 16, v.tag);
        check(r == CRYPTO_OK && olen == 32 && !memcmp(out, v.ct, 16) && !memcmp(out + 16, v.tag, 16),
              idx, "encrypt", d.c_str());
        check(ctx.seq_num_enc == 1, idx, "encrypt seq_num_enc++");

        // 2. decrypt oracle CT||TAG
        uint8_t in[32], pt[16]; size_t plen = 0;
        memcpy(in, v.ct, 16); memcpy(in + 16, v.tag, 16);
        r = hal_aes_gcm_hw_decrypt(&ctx, in, 32, nullptr, 0, pt, &plen);
        check(r == CRYPTO_OK && plen == 16 && !memcmp(pt, v.pt, 16), idx, "decrypt",
              word_diff("PT", pt, v.pt).c_str());
        check(ctx.seq_num_dec == 1, idx, "decrypt seq_num_dec++");

        // 3. tampered tag must be rejected, output wiped, seq unchanged
        ctx.seq_num_dec = 0;
        in[16 + (i % 16)] ^= (uint8_t)(1u << (i % 8));
        memset(pt, 0xA5, 16);
        r = hal_aes_gcm_hw_decrypt(&ctx, in, 32, nullptr, 0, pt, &plen);
        bool wiped = true; for (int k = 0; k < 16; k++) wiped &= (pt[k] == 0);
        check(r == CRYPTO_ERR_AUTH && wiped && ctx.seq_num_dec == 0, idx, "tampered tag rejected");

        // 4. round trip with a non-zero sequence number (IV = seed ^ seq)
        ctx.seq_num_enc = ctx.seq_num_dec = 0x0102030405060708ull + i;
        r = hal_aes_gcm_hw_encrypt(&ctx, v.pt, 16, nullptr, 0, out, &olen);
        int r2 = hal_aes_gcm_hw_decrypt(&ctx, out, olen, nullptr, 0, pt, &plen);
        check(r == CRYPTO_OK && r2 == CRYPTO_OK && !memcmp(pt, v.pt, 16), idx, "round trip seq!=0");
    }

    // 5. malformed requests
    {
        session_ctx_t ctx; memset(&ctx, 0, sizeof ctx);
        uint8_t buf[64] = {0}, o[64]; size_t l;
        check(hal_aes_gcm_hw_decrypt(&ctx, buf, 8, nullptr, 0, o, &l) == CRYPTO_ERR_INVALID, -1, "8-byte CT -> INVALID");
        check(hal_aes_gcm_hw_encrypt(&ctx, buf, 16, nullptr, 4, o, &l) == CRYPTO_ERR_INVALID, -1, "AAD NULL, len 4 -> INVALID");
    }

    printf("COSIM RESULT lat=%d rand=%d seed=%u : %d checks pass, %d fail (%llu cycles)\n",
           g_lat, g_rand, seed, n_pass, n_fail, (unsigned long long)cycles);
    dut->final();
    delete dut;
    return n_fail ? 1 : 0;
}
