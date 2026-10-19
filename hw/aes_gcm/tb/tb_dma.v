`timescale 1 ns / 1 ps
// ============================================================================
// tb_dma.v - system test: Xilinx AXI DMA 7.1 (real IP, simple mode, 128-bit,
// 64-bit addresses) + gcm_axi_v1_0 (stream mode) + AXI4 memory model.
//
// Per vector, the register sequence the HAL DMA backend will use:
//   S2MM: DMACR.RS, DA/DA_MSB = out, LENGTH = ceil16(msg) + 16   (arm)
//   GCM : KEY, NONCE, AAD_LEN, MSG_LEN, CTRL = INIT[|DEC], 0, wait !BUSY,
//         CTRL = STREAM, 0
//   MM2S: DMACR.RS, SA/SA_MSB = in, LENGTH = ceil16(aad) + ceil16(msg)
//         (skipped when 0: the accelerator then emits only the tag)
//   wait S2MM_DMASR.IOC, check DMASR error bits, clear IOC
// Encrypt: out = CT | zero pad | TAG.  Decrypt: out = PT | pad | computed tag.
// Back to back, no reset between vectors.
//
// Plusargs: +SEED=n (memory stall pattern seed is a parameter; this seed
//           randomises gaps between register accesses)  +N=n  +QUIET
// ============================================================================
module tb_dma;
    reg clk = 0, resetn = 0;
    always #5 clk = ~clk;

    // ---------------- AXI-Lite masters (GCM: 7-bit, DMA: 10-bit address)
    reg  [6:0]  g_awaddr = 0; reg g_awvalid = 0; wire g_awready;
    reg  [31:0] g_wdata = 0;  reg g_wvalid = 0;  wire g_wready;
    wire [1:0]  g_bresp; wire g_bvalid; reg g_bready = 0;
    reg  [6:0]  g_araddr = 0; reg g_arvalid = 0; wire g_arready;
    wire [31:0] g_rdata; wire [1:0] g_rresp; wire g_rvalid; reg g_rready = 0;

    reg  [9:0]  d_awaddr = 0; reg d_awvalid = 0; wire d_awready;
    reg  [31:0] d_wdata = 0;  reg d_wvalid = 0;  wire d_wready;
    wire [1:0]  d_bresp; wire d_bvalid; reg d_bready = 0;
    reg  [9:0]  d_araddr = 0; reg d_arvalid = 0; wire d_arready;
    wire [31:0] d_rdata; wire [1:0] d_rresp; wire d_rvalid; reg d_rready = 0;

    // ---------------- streams
    wire [127:0] mm2s_tdata;  wire [15:0] mm2s_tkeep; wire mm2s_tvalid, mm2s_tready, mm2s_tlast;
    wire [127:0] s2mm_tdata;  wire [15:0] s2mm_tkeep; wire s2mm_tvalid, s2mm_tready, s2mm_tlast;

    // ---------------- DMA memory ports
    wire [63:0] ar_addr, aw_addr; wire [7:0] ar_len, aw_len; wire [2:0] ar_size, aw_size, ar_prot, aw_prot;
    wire [1:0]  ar_burst, aw_burst, r_resp, b_resp; wire [3:0] ar_cache, aw_cache;
    wire ar_valid, ar_ready, r_last, r_valid, r_ready, aw_valid, aw_ready, w_last, w_valid, w_ready, b_valid, b_ready;
    wire [127:0] r_data, w_data; wire [15:0] w_strb;
    wire mm2s_irq, s2mm_irq;

    gcm_axi_v1_0 #(.C_S00_AXI_DATA_WIDTH(32), .C_S00_AXI_ADDR_WIDTH(7)) u_gcm (
        .s_axis_tdata(mm2s_tdata), .s_axis_tvalid(mm2s_tvalid), .s_axis_tready(mm2s_tready), .s_axis_tlast(mm2s_tlast),
        .m_axis_tdata(s2mm_tdata), .m_axis_tkeep(s2mm_tkeep), .m_axis_tvalid(s2mm_tvalid),
        .m_axis_tready(s2mm_tready), .m_axis_tlast(s2mm_tlast),
        .s00_axi_aclk(clk), .s00_axi_aresetn(resetn),
        .s00_axi_awaddr(g_awaddr), .s00_axi_awprot(3'b0), .s00_axi_awvalid(g_awvalid), .s00_axi_awready(g_awready),
        .s00_axi_wdata(g_wdata), .s00_axi_wstrb(4'hF), .s00_axi_wvalid(g_wvalid), .s00_axi_wready(g_wready),
        .s00_axi_bresp(g_bresp), .s00_axi_bvalid(g_bvalid), .s00_axi_bready(g_bready),
        .s00_axi_araddr(g_araddr), .s00_axi_arprot(3'b0), .s00_axi_arvalid(g_arvalid), .s00_axi_arready(g_arready),
        .s00_axi_rdata(g_rdata), .s00_axi_rresp(g_rresp), .s00_axi_rvalid(g_rvalid), .s00_axi_rready(g_rready));

    axi_dma_0 u_dma (
        .s_axi_lite_aclk(clk), .m_axi_mm2s_aclk(clk), .m_axi_s2mm_aclk(clk), .axi_resetn(resetn),
        .s_axi_lite_awvalid(d_awvalid), .s_axi_lite_awready(d_awready), .s_axi_lite_awaddr(d_awaddr),
        .s_axi_lite_wvalid(d_wvalid), .s_axi_lite_wready(d_wready), .s_axi_lite_wdata(d_wdata),
        .s_axi_lite_bresp(d_bresp), .s_axi_lite_bvalid(d_bvalid), .s_axi_lite_bready(d_bready),
        .s_axi_lite_arvalid(d_arvalid), .s_axi_lite_arready(d_arready), .s_axi_lite_araddr(d_araddr),
        .s_axi_lite_rvalid(d_rvalid), .s_axi_lite_rready(d_rready), .s_axi_lite_rdata(d_rdata), .s_axi_lite_rresp(d_rresp),
        .m_axi_mm2s_araddr(ar_addr), .m_axi_mm2s_arlen(ar_len), .m_axi_mm2s_arsize(ar_size), .m_axi_mm2s_arburst(ar_burst),
        .m_axi_mm2s_arprot(ar_prot), .m_axi_mm2s_arcache(ar_cache), .m_axi_mm2s_arvalid(ar_valid), .m_axi_mm2s_arready(ar_ready),
        .m_axi_mm2s_rdata(r_data), .m_axi_mm2s_rresp(r_resp), .m_axi_mm2s_rlast(r_last), .m_axi_mm2s_rvalid(r_valid),
        .m_axi_mm2s_rready(r_ready), .mm2s_prmry_reset_out_n(),
        .m_axis_mm2s_tdata(mm2s_tdata), .m_axis_mm2s_tkeep(mm2s_tkeep), .m_axis_mm2s_tvalid(mm2s_tvalid),
        .m_axis_mm2s_tready(mm2s_tready), .m_axis_mm2s_tlast(mm2s_tlast),
        .m_axi_s2mm_awaddr(aw_addr), .m_axi_s2mm_awlen(aw_len), .m_axi_s2mm_awsize(aw_size), .m_axi_s2mm_awburst(aw_burst),
        .m_axi_s2mm_awprot(aw_prot), .m_axi_s2mm_awcache(aw_cache), .m_axi_s2mm_awvalid(aw_valid), .m_axi_s2mm_awready(aw_ready),
        .m_axi_s2mm_wdata(w_data), .m_axi_s2mm_wstrb(w_strb), .m_axi_s2mm_wlast(w_last), .m_axi_s2mm_wvalid(w_valid),
        .m_axi_s2mm_wready(w_ready), .m_axi_s2mm_bresp(b_resp), .m_axi_s2mm_bvalid(b_valid), .m_axi_s2mm_bready(b_ready),
        .s2mm_prmry_reset_out_n(),
        .s_axis_s2mm_tdata(s2mm_tdata), .s_axis_s2mm_tkeep(s2mm_tkeep), .s_axis_s2mm_tvalid(s2mm_tvalid),
        .s_axis_s2mm_tready(s2mm_tready), .s_axis_s2mm_tlast(s2mm_tlast),
        .mm2s_introut(mm2s_irq), .s2mm_introut(s2mm_irq), .axi_dma_tstvec());

`ifndef MEM_STALL
`define MEM_STALL 25
`endif
    axi_mem_model #(.AW(16), .STALL_PCT(`MEM_STALL), .SEED(11)) u_mem (
        .clk(clk), .resetn(resetn),
        .araddr(ar_addr), .arlen(ar_len), .arsize(ar_size), .arburst(ar_burst), .arvalid(ar_valid), .arready(ar_ready),
        .rdata(r_data), .rresp(r_resp), .rlast(r_last), .rvalid(r_valid), .rready(r_ready),
        .awaddr(aw_addr), .awlen(aw_len), .awsize(aw_size), .awburst(aw_burst), .awvalid(aw_valid), .awready(aw_ready),
        .wdata(w_data), .wstrb(w_strb), .wlast(w_last), .wvalid(w_valid), .wready(w_ready),
        .bresp(b_resp), .bvalid(b_valid), .bready(b_ready));

    // ---------------- register maps
    localparam G_KEY0 = 7'h00, G_NONCE0 = 7'h30, G_CTRL = 7'h40, G_STATUS = 7'h44, G_TAG0 = 7'h48,
               G_AADLEN = 7'h6C, G_MSGLEN = 7'h70;
    localparam D_MM2S_CR = 10'h00, D_MM2S_SR = 10'h04, D_MM2S_SA = 10'h18, D_MM2S_SA_MSB = 10'h1C,
               D_MM2S_LEN = 10'h28, D_S2MM_CR = 10'h30, D_S2MM_SR = 10'h34, D_S2MM_DA = 10'h48,
               D_S2MM_DA_MSB = 10'h4C, D_S2MM_LEN = 10'h58;
    // Buffers above 4 GB, as KR260 DDR above 0x8_0000_0000 can be: exercises the *_MSB registers.
    localparam [63:0] IN_BASE = 64'h0000_0008_0000_0000, OUT_BASE = 64'h0000_0008_0000_8000;

    integer seed, quiet, nmax;
    task gap; begin repeat ((($random(seed) & 32'h7fffffff) % 4)) @(posedge clk); end endtask

    task g_wr(input [6:0] a, input [31:0] d); begin
        gap;
        @(negedge clk); g_awaddr = a; g_awvalid = 1; g_wdata = d; g_wvalid = 1; g_bready = 1;
        @(posedge clk); while (!(g_awready && g_wready)) @(posedge clk);
        @(negedge clk); g_awvalid = 0; g_wvalid = 0;
        @(posedge clk); while (!g_bvalid) @(posedge clk);
        @(negedge clk); g_bready = 0;
    end endtask
    task g_rd(input [6:0] a, output [31:0] d); begin
        gap;
        @(negedge clk); g_araddr = a; g_arvalid = 1; g_rready = 1;
        @(posedge clk); while (!g_arready) @(posedge clk);
        @(negedge clk); g_arvalid = 0;
        @(posedge clk); while (!g_rvalid) @(posedge clk);
        d = g_rdata; @(negedge clk); g_rready = 0;
    end endtask
    // AXI DMA lite slave may accept AW and W independently: drive both, wait for each.
    task d_wr(input [9:0] a, input [31:0] d); reg aw_done, w_done; begin
        gap;
        @(negedge clk); d_awaddr = a; d_awvalid = 1; d_wdata = d; d_wvalid = 1; d_bready = 1;
        aw_done = 0; w_done = 0;
        while (!(aw_done && w_done)) begin
            @(posedge clk);
            if (d_awready && d_awvalid) aw_done = 1;
            if (d_wready && d_wvalid) w_done = 1;
            @(negedge clk);
            if (aw_done) d_awvalid = 0;
            if (w_done) d_wvalid = 0;
        end
        @(posedge clk); while (!d_bvalid) @(posedge clk);
        if (d_bresp != 2'b00) $display("  !! DMA write 0x%03h BRESP=%0d", a, d_bresp);
        @(negedge clk); d_bready = 0;
    end endtask
    task d_rd(input [9:0] a, output [31:0] d); begin
        gap;
        @(negedge clk); d_araddr = a; d_arvalid = 1; d_rready = 1;
        @(posedge clk); while (!d_arready) @(posedge clk);
        @(negedge clk); d_arvalid = 0;
        @(posedge clk); while (!d_rvalid) @(posedge clk);
        d = d_rdata; @(negedge clk); d_rready = 0;
    end endtask

    // ---------------- vectors
    reg [7:0]  vb [0:65535];
    reg [31:0] vd [0:4095];
    integer nvec;

    function [31:0] be32(input integer off); begin
        be32 = {vb[off], vb[off+1], vb[off+2], vb[off+3]};
    end endfunction
    function integer pad16(input integer n); begin pad16 = (n + 15) / 16 * 16; end endfunction

    integer n_pass, n_fail, n_dmaerr;
    integer v, i, off, la, lm, valid, dec, in_len, out_len, o_aad, o_pt, o_ct, o_tag, t;
    reg [31:0] w, sr_mm2s, sr_s2mm;
    reg ok, tag_eq, pad_ok, data_ok, dma_ok, written;
    integer cyc0, cyc_total;

    task run(input integer v, input integer dec); begin
        off = vd[4*v]; la = vd[4*v+1]; lm = vd[4*v+2]; valid = vd[4*v+3][0];
        o_aad = off + 48; o_pt = o_aad + pad16(la); o_ct = o_pt + pad16(lm); o_tag = o_ct + pad16(lm);
        in_len = pad16(la) + pad16(lm); out_len = pad16(lm) + 16;

        // input buffer = AAD | pad | message | pad ; output buffer poisoned
        for (i = 0; i < pad16(la); i = i + 1) u_mem.mem[IN_BASE[15:0] + i] = vb[o_aad + i];
        for (i = 0; i < pad16(lm); i = i + 1) u_mem.mem[IN_BASE[15:0] + pad16(la) + i] = dec ? vb[o_ct + i] : vb[o_pt + i];
        for (i = 0; i < out_len; i = i + 1) u_mem.mem[OUT_BASE[15:0] + i] = 8'hEE;
        cyc0 = $time / 10;

        d_wr(D_S2MM_CR, 32'h1);
        d_wr(D_S2MM_DA, OUT_BASE[31:0]); d_wr(D_S2MM_DA_MSB, OUT_BASE[63:32]);
        d_wr(D_S2MM_LEN, out_len);
        for (i = 0; i < 8; i = i + 1) g_wr(G_KEY0 + 4*i, be32(off + 4*i));
        for (i = 0; i < 3; i = i + 1) g_wr(G_NONCE0 + 4*i, be32(off + 32 + 4*i));
        g_wr(G_NONCE0 + 12, 32'h1);
        g_wr(G_AADLEN, la); g_wr(G_MSGLEN, lm);
        g_wr(G_CTRL, dec ? 32'h9 : 32'h1); g_wr(G_CTRL, 0);
        t = 0; g_rd(G_STATUS, w); while (w[4] && t < 10000) begin g_rd(G_STATUS, w); t = t + 1; end
        g_wr(G_CTRL, 32'h10); g_wr(G_CTRL, 0);
        if (in_len > 0) begin
            d_wr(D_MM2S_CR, 32'h1);
            d_wr(D_MM2S_SA, IN_BASE[31:0]); d_wr(D_MM2S_SA_MSB, IN_BASE[63:32]);
            d_wr(D_MM2S_LEN, in_len);
        end
        t = 0; d_rd(D_S2MM_SR, sr_s2mm);
        while (!sr_s2mm[12] && t < 20000) begin d_rd(D_S2MM_SR, sr_s2mm); t = t + 1; end
        d_rd(D_MM2S_SR, sr_mm2s);
        cyc_total = cyc_total + ($time / 10 - cyc0);
        dma_ok = !(t >= 20000 || sr_s2mm[6:4] || (in_len > 0 && (sr_mm2s[6:4] || !sr_mm2s[12])));
        if (!dma_ok) begin
            n_dmaerr = n_dmaerr + 1;
            $display("  !! v%0d DMA: S2MM_SR=%08h MM2S_SR=%08h timeout=%0d", v, sr_s2mm, sr_mm2s, t >= 20000);
        end
        d_wr(D_S2MM_SR, 32'h1000);
        if (in_len > 0) d_wr(D_MM2S_SR, 32'h1000);

        // check
        data_ok = 1; pad_ok = 1; tag_eq = 1;
        for (i = 0; i < lm; i = i + 1)
            if (u_mem.mem[OUT_BASE[15:0] + i] !== (dec ? vb[o_pt + i] : vb[o_ct + i])) data_ok = 0;
        for (i = lm; i < pad16(lm); i = i + 1)
            if (u_mem.mem[OUT_BASE[15:0] + i] !== 8'h00) pad_ok = 0;
        for (i = 0; i < 16; i = i + 1)
            if (u_mem.mem[OUT_BASE[15:0] + pad16(lm) + i] !== vb[o_tag + i]) tag_eq = 0;
        // the tag beat must have been written (output poisoned with 0xEE before)
        written = 0;
        for (i = 0; i < 16; i = i + 1)
            if (u_mem.mem[OUT_BASE[15:0] + pad16(lm) + i] !== 8'hEE) written = 1;
        ok = dma_ok && written && pad_ok && (valid ? (tag_eq && data_ok) : !tag_eq);
        if (ok) n_pass = n_pass + 1; else n_fail = n_fail + 1;
        if (!quiet || !ok)
            $display("v%03d %s AAD %3d B MSG %3d B %-7s : %s%s%s%s", v, dec ? "DEC" : "ENC", la, lm,
                     valid ? "valid" : "invalid", ok ? "PASS" : "FAIL",
                     (valid && !data_ok) ? " data" : "", pad_ok ? "" : " pad",
                     (valid && !tag_eq) ? " tag" : (!written ? " not-written" : (!dma_ok ? " dma" : "")));
    end endtask

    initial begin
        if (!$value$plusargs("SEED=%d", seed)) seed = 1;
        if (!$value$plusargs("N=%d", nmax)) nmax = 4096;
        quiet = $test$plusargs("QUIET");
        for (i = 0; i < 4096; i = i + 1) vd[i] = 32'hFFFFFFFF;
        $readmemh("dma_bytes.memh", vb);
        $readmemh("dma_desc.memh", vd);
        nvec = 0; while (nvec < 1024 && vd[4*nvec] !== 32'hFFFFFFFF) nvec = nvec + 1;
        if (nvec > nmax) nvec = nmax;
        $display("CONFIG tb_dma: AXI DMA 7.1 + gcm stream, vectors=%0d seed=%0d mem_stall=%0d%%", nvec, seed, `MEM_STALL);
        n_pass = 0; n_fail = 0; n_dmaerr = 0; cyc_total = 0;
        resetn = 0; repeat (32) @(posedge clk); resetn = 1; repeat (16) @(posedge clk);

        for (v = 0; v < nvec; v = v + 1) begin
            if (vd[4*v+3][0]) run(v, 0);     // encrypt valid vectors
            run(v, 1);                       // decrypt all (invalid: tag must differ)
        end
        $display("RESULT tb_dma: %0d pass, %0d fail, %0d DMA errors, memory model errors %0d, %0d cycles",
                 n_pass, n_fail, n_dmaerr, u_mem.errors, cyc_total);
        $finish;
    end
    initial begin #500_000_000; $display("GLOBAL TIMEOUT"); $finish; end
endmodule
