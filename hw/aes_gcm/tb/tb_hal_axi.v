`timescale 1 ns / 1 ps
// ============================================================================
// tb_hal_axi.v - self-checking AXI4-Lite testbench for gcm_axi_v1_0_S00_AXI
//
// Replays the register sequence of hal/aes_gcm_hw.c (commit c88eb56) so that
// sim sees what the board sees.  Many sessions back to back, no reset.
//
// Plusargs
//   +MODE=0  legacy  : order of tb_gcm_axi.v (KEY,NONCE,BLOCK,INIT) + fixed
//                      300/300/600-cycle waits, no STATUS polling
//   +MODE=1  hal-enc : exact hal_aes_gcm_hw_encrypt() sequence, STATUS polled
//                      immediately after each CTRL write (no extra delay)
//   +MODE=2  hal-dec : exact hal_aes_gcm_hw_decrypt() sequence (feeds CT)
//   +MODE=3  hal-enc with NONCE written before CTRL_INIT (isolates that bug)
//   +MODE=4  hal-dec with NONCE written before CTRL_INIT
//   +MODE=5  fixed HAL protocol: KEY,NONCE, CTRL=INIT[|DEC], wait !BUSY,
//            BLOCK, NEXT, wait VALID, read, DONE, wait TAG_READY, read.
//            Odd sessions decrypt.  +ABORT=k: every k-th session skips
//            DONE (abandoned session) - the next session must still work.
//   +LAT=n   idle cycles between AXI transactions (CPU/interconnect model)
//   +RLAT    randomise gap in [0,LAT] per transaction (uses +SEED)
//   +SEED=n  random seed (always printed)
//   +N=n     number of sessions (default 24)
//   +PICK=0  vectors in order | 1 random | 2 same vector every session
//   +VEC=f   $readmemh file (KEY|IV|PT|CT|TAG, 736 bits per line)
//   +QUIET   one line per session
// ============================================================================
module tb_hal_axi;

    reg aclk = 0, aresetn = 0;
    always #5 aclk = ~aclk;

    reg  [6:0]  awaddr = 0; reg awvalid = 0; wire awready;
    reg  [31:0] wdata  = 0; reg [3:0] wstrb = 4'hF; reg wvalid = 0; wire wready;
    wire [1:0]  bresp;  wire bvalid; reg bready = 0;
    reg  [6:0]  araddr = 0; reg arvalid = 0; wire arready;
    wire [31:0] rdata;  wire [1:0] rresp; wire rvalid; reg rready = 0;

    gcm_axi_v1_0_S00_AXI #(.C_S_AXI_DATA_WIDTH(32), .C_S_AXI_ADDR_WIDTH(7)) dut (
        .S_AXI_ACLK(aclk), .S_AXI_ARESETN(aresetn),
        .S_AXI_AWADDR(awaddr), .S_AXI_AWPROT(3'b0), .S_AXI_AWVALID(awvalid), .S_AXI_AWREADY(awready),
        .S_AXI_WDATA(wdata), .S_AXI_WSTRB(wstrb), .S_AXI_WVALID(wvalid), .S_AXI_WREADY(wready),
        .S_AXI_BRESP(bresp), .S_AXI_BVALID(bvalid), .S_AXI_BREADY(bready),
        .S_AXI_ARADDR(araddr), .S_AXI_ARPROT(3'b0), .S_AXI_ARVALID(arvalid), .S_AXI_ARREADY(arready),
        .S_AXI_RDATA(rdata), .S_AXI_RRESP(rresp), .S_AXI_RVALID(rvalid), .S_AXI_RREADY(rready),
        // stream mode not used here: inputs tied off
        .s_axis_tdata(128'h0), .s_axis_tvalid(1'b0), .s_axis_tready(), .s_axis_tlast(1'b0),
        .m_axis_tdata(), .m_axis_tkeep(), .m_axis_tvalid(), .m_axis_tready(1'b0), .m_axis_tlast());

    // ---------------------------------------------------------------- map
    localparam KEY0 = 7'h00, BLK0 = 7'h20, NON0 = 7'h30, CTRL = 7'h40,
               STAT = 7'h44, TAG0 = 7'h48;
    localparam C_INIT = 32'h1, C_NEXT = 32'h2, C_DONE = 32'h4, C_DEC = 32'h8;
    localparam S_READY = 32'h1, S_VALID = 32'h2, S_TAGRDY = 32'h4,
               S_BUSY = 32'h10, S_ERR = 32'h20;
    localparam POLL_MAX = 20000;

    // ---------------------------------------------------------------- config
    integer mode, lat, seed, seed0, nsess, pick, rlat, quiet, abort_k, n_abort, n_err;
    reg [31:0] last_stat;
    reg [1023:0] vecfile;
    reg [735:0] vec [0:255];
    integer nvec;

    // ---------------------------------------------------------------- AXI master
    task gap; integer g; begin
        g = rlat ? (($random(seed) & 32'h7fffffff) % (lat + 1)) : lat;
        repeat (g) @(posedge aclk);
    end endtask

    task axi_wr(input [6:0] a, input [31:0] d); begin
        gap;
        @(negedge aclk); awaddr = a; awvalid = 1; wdata = d; wvalid = 1; bready = 1;
        @(posedge aclk); while (!(awready && wready)) @(posedge aclk);
        @(negedge aclk); awvalid = 0; wvalid = 0;
        @(posedge aclk); while (!bvalid) @(posedge aclk);
        @(negedge aclk); bready = 0;
    end endtask

    task axi_rd(input [6:0] a, output [31:0] d); begin
        gap;
        @(negedge aclk); araddr = a; arvalid = 1; rready = 1;
        @(posedge aclk); while (!arready) @(posedge aclk);
        @(negedge aclk); arvalid = 0;
        @(posedge aclk); while (!rvalid) @(posedge aclk);
        d = rdata; @(negedge aclk); rready = 0;
    end endtask

    // HAL: while (!(STATUS & bit)) { if (++t > POLL_TIMEOUT) fail; }
    task poll(input [31:0] bitmask, output integer npolls); reg [31:0] s; begin
        npolls = 0;
        axi_rd(STAT, s); npolls = 1;
        while (!(s & bitmask) && npolls < POLL_MAX) begin
            axi_rd(STAT, s); npolls = npolls + 1;
        end
        if (npolls >= POLL_MAX) $display("  !! POLL TIMEOUT on STATUS mask %0h", bitmask);
        last_stat = s;
    end endtask

    // while (STATUS & bit) { ... }
    task poll_clr(input [31:0] bitmask, output integer npolls); reg [31:0] s; begin
        npolls = 0;
        axi_rd(STAT, s); npolls = 1;
        while ((s & bitmask) && npolls < POLL_MAX) begin
            axi_rd(STAT, s); npolls = npolls + 1;
        end
        if (npolls >= POLL_MAX) $display("  !! POLL TIMEOUT waiting for STATUS mask %0h clear", bitmask);
        last_stat = s;
    end endtask

    // ---------------------------------------------------------------- monitors
    // Pulses the wrapper FSM / core FSM ignore because they are not in the
    // accepting state.  Each counted pulse is a lost command.
    integer drop_w_init, drop_w_next, drop_w_done;
    integer drop_c_init, drop_c_next, drop_c_done, n_keysched;
    reg [255:0] key_used; reg [127:0] j0_used; reg key_seen, j0_seen;
    integer hist_w [0:63]; integer hist_c [0:15]; integer k;

    always @(posedge aclk) if (aresetn) begin
        hist_w[dut.gcm_state] = hist_w[dut.gcm_state] + 1;
        hist_c[dut.gcm_inst.core.gcm_ctrl_reg] = hist_c[dut.gcm_inst.core.gcm_ctrl_reg] + 1;
        if (dut.gcm_state != 0) begin
            if (dut.init_pulse) drop_w_init = drop_w_init + 1;
            if (dut.next_pulse) drop_w_next = drop_w_next + 1;
            if (dut.done_pulse) drop_w_done = drop_w_done + 1;
        end
        if (dut.gcm_inst.init_reg && dut.gcm_inst.core.busy) drop_c_init = drop_c_init + 1;
        if (dut.gcm_inst.next_reg && dut.gcm_inst.core.gcm_ctrl_reg != 4'h4) drop_c_next = drop_c_next + 1;
        if (dut.gcm_inst.done_reg && dut.gcm_inst.core.gcm_ctrl_reg != 4'h4) drop_c_done = drop_c_done + 1;
        if (dut.gcm_inst.core.aes_init) begin
            key_used = dut.gcm_inst.core_key; key_seen = 1; n_keysched = n_keysched + 1;
        end
        if (dut.gcm_inst.core.ctr_init) begin j0_used = dut.gcm_inst.core_nonce; j0_seen = 1; end
    end

    task clr_mon; begin
        drop_w_init = 0; drop_w_next = 0; drop_w_done = 0;
        drop_c_init = 0; drop_c_next = 0; drop_c_done = 0;
        key_seen = 0; j0_seen = 0; n_keysched = 0;
    end endtask

    // ---------------------------------------------------------------- session
    reg [127:0] prev_ct, prev_tag;
    integer n_ok, n_ct_bad, n_tag_bad, n_key_bad, n_j0_bad, n_cmd_lost;
    integer tot_polls;

    task session(input integer s, input [735:0] v);
        reg [255:0] key; reg [95:0] iv; reg [127:0] pt, ect, etag;
        reg [127:0] din, dout, tag; reg [31:0] w; integer i, np;
        reg [3:0] ctm, tgm, ctst, tgst; reg kok, jok, dec, aborted, err;
    begin
        key = v[735:480]; iv = v[479:384]; pt = v[383:256];
        ect = v[255:128]; etag = v[127:0];
        dec = (mode == 2 || mode == 4 || (mode == 5 && s[0]));
        aborted = (mode == 5 && abort_k > 0 && (s % abort_k) == abort_k - 1);
        din = dec ? ect : pt;
        tag = 0; err = 0;
        clr_mon; tot_polls = 0;

        if (mode == 0) begin
            // ---- legacy tb_gcm_axi.v order + fixed waits
            for (i = 0; i < 8; i = i + 1) axi_wr(KEY0 + 4*i, key[255-32*i -: 32]);
            for (i = 0; i < 3; i = i + 1) axi_wr(NON0 + 4*i, iv[95-32*i -: 32]);
            axi_wr(NON0 + 12, 32'h1);
            for (i = 0; i < 4; i = i + 1) axi_wr(BLK0 + 4*i, din[127-32*i -: 32]);
            axi_wr(CTRL, C_INIT); axi_wr(CTRL, 0); repeat (300) @(posedge aclk);
            axi_wr(CTRL, C_NEXT); axi_wr(CTRL, 0); repeat (300) @(posedge aclk);
            axi_wr(CTRL, C_DONE); axi_wr(CTRL, 0); repeat (600) @(posedge aclk);
            for (i = 0; i < 4; i = i + 1) begin axi_rd(BLK0 + 4*i, w); dout[127-32*i -: 32] = w; end
            for (i = 0; i < 4; i = i + 1) begin axi_rd(TAG0 + 4*i, w); tag[127-32*i -: 32] = w; end
        end else if (mode == 5) begin
            // ---- corrected HAL protocol (needs STATUS.BUSY / fresh VALID, TAG_READY)
            for (i = 0; i < 8; i = i + 1) axi_wr(KEY0 + 4*i, key[255-32*i -: 32]);
            for (i = 0; i < 3; i = i + 1) axi_wr(NON0 + 4*i, iv[95-32*i -: 32]);
            axi_wr(NON0 + 12, 32'h1);
            axi_wr(CTRL, dec ? (C_INIT | C_DEC) : C_INIT);
            axi_wr(CTRL, 0);
            poll_clr(S_BUSY, np); tot_polls = tot_polls + np; err = err | |(last_stat & S_ERR);
            for (i = 0; i < 4; i = i + 1) axi_wr(BLK0 + 4*i, din[127-32*i -: 32]);
            axi_wr(CTRL, C_NEXT);
            axi_wr(CTRL, 0);
            poll(S_VALID | S_ERR, np); tot_polls = tot_polls + np; err = err | |(last_stat & S_ERR);
            for (i = 0; i < 4; i = i + 1) begin axi_rd(BLK0 + 4*i, w); dout[127-32*i -: 32] = w; end
            if (!aborted) begin
                axi_wr(CTRL, C_DONE);
                axi_wr(CTRL, 0);
                poll(S_TAGRDY | S_ERR, np); tot_polls = tot_polls + np; err = err | |(last_stat & S_ERR);
                for (i = 0; i < 4; i = i + 1) begin axi_rd(TAG0 + 4*i, w); tag[127-32*i -: 32] = w; end
            end
        end else begin
            // ---- hw_init_session()
            for (i = 0; i < 8; i = i + 1) axi_wr(KEY0 + 4*i, key[255-32*i -: 32]);
            if (mode == 3 || mode == 4) begin
                for (i = 0; i < 3; i = i + 1) axi_wr(NON0 + 4*i, iv[95-32*i -: 32]);
                axi_wr(NON0 + 12, 32'h1);
            end
            axi_wr(CTRL, (mode == 2 || mode == 4) ? (C_INIT | C_DEC) : C_INIT);
            poll(S_READY, np); tot_polls = tot_polls + np;
            axi_wr(CTRL, 0);
            if (mode != 3 && mode != 4) begin
                for (i = 0; i < 3; i = i + 1) axi_wr(NON0 + 4*i, iv[95-32*i -: 32]);
                axi_wr(NON0 + 12, 32'h1);
            end
            // ---- one block
            for (i = 0; i < 4; i = i + 1) axi_wr(BLK0 + 4*i, din[127-32*i -: 32]);
            axi_wr(CTRL, C_NEXT);
            poll(S_VALID, np); tot_polls = tot_polls + np;
            axi_wr(CTRL, 0);
            for (i = 0; i < 4; i = i + 1) begin axi_rd(BLK0 + 4*i, w); dout[127-32*i -: 32] = w; end
            // ---- finalize: HAL polls READY (bit0), not TAG_READY (bit2)
            axi_wr(CTRL, C_DONE);
            poll(S_READY, np); tot_polls = tot_polls + np;
            axi_wr(CTRL, 0);
            for (i = 0; i < 4; i = i + 1) begin axi_rd(TAG0 + 4*i, w); tag[127-32*i -: 32] = w; end
        end

        // ---- scoring, per 32-bit word (word0 = bits 127:96 = bytes 0-3)
        for (i = 0; i < 4; i = i + 1) begin
            ctm[3-i]  = (dout[127-32*i -: 32] == (dec ? pt[127-32*i -: 32] : ect[127-32*i -: 32]));
            tgm[3-i]  = aborted || (tag [127-32*i -: 32] == etag[127-32*i -: 32]);
            ctst[3-i] = (dout[127-32*i -: 32] == prev_ct[127-32*i -: 32]);
            tgst[3-i] = (tag [127-32*i -: 32] == prev_tag[127-32*i -: 32]);
        end
        kok = key_seen && (key_used == key);
        jok = j0_seen  && (j0_used  == {iv, 32'h1});
        if (ctm != 4'hf) n_ct_bad  = n_ct_bad + 1;
        if (tgm != 4'hf) n_tag_bad = n_tag_bad + 1;
        if (!kok) n_key_bad = n_key_bad + 1;
        if (!jok) n_j0_bad  = n_j0_bad + 1;
        if (drop_w_init + drop_w_next + drop_w_done + drop_c_init + drop_c_next + drop_c_done)
            n_cmd_lost = n_cmd_lost + 1;
        if (ctm == 4'hf && tgm == 4'hf && !err) n_ok = n_ok + 1;
        if (aborted) n_abort = n_abort + 1;
        if (err) n_err = n_err + 1;

        $display("S%02d %s %s %s%s%s| CTw[0..3]=%b%b%b%b TAGw[0..3]=%b%b%b%b | stale(prev) CT=%b%b%b%b TAG=%b%b%b%b | key %s J0 %s | ks=%0d lost W:i%0d n%0d d%0d C:i%0d n%0d d%0d | polls=%0d core@end=%0h",
            s, dec ? "DEC" : "ENC", (ctm == 4'hf) ? "CT-ok " : "CT-BAD", (tgm == 4'hf) ? "TAG-ok " : "TAG-BAD",
            aborted ? "(aborted, no DONE) " : "", err ? "ERR " : "",
            ctm[3], ctm[2], ctm[1], ctm[0], tgm[3], tgm[2], tgm[1], tgm[0],
            ctst[3], ctst[2], ctst[1], ctst[0], tgst[3], tgst[2], tgst[1], tgst[0],
            kok ? "ok" : (key_seen ? "STALE" : "NONE"), jok ? "ok" : (j0_seen ? "BAD" : "NONE"),
            n_keysched, drop_w_init, drop_w_next, drop_w_done, drop_c_init, drop_c_next, drop_c_done,
            tot_polls, dut.gcm_inst.core.gcm_ctrl_reg);
        if (!quiet && (ctm != 4'hf || tgm != 4'hf)) begin
            $display("     got CT %h TAG %h", dout, tag);
            $display("     exp CT %h TAG %h", dec ? pt : ect, etag);
            if (j0_seen && !jok) $display("     J0 used %h expected %h", j0_used, {iv, 32'h1});
        end
        prev_ct = dout; prev_tag = tag;
    end endtask

    // ---------------------------------------------------------------- main
    integer s, idx;
    initial begin
        if (!$value$plusargs("MODE=%d", mode)) mode = 1;
        if (!$value$plusargs("LAT=%d", lat)) lat = 0;
        if (!$value$plusargs("SEED=%d", seed)) seed = 1;
        seed0 = seed;
        if (!$value$plusargs("N=%d", nsess)) nsess = 24;
        if (!$value$plusargs("PICK=%d", pick)) pick = 0;
        if (!$value$plusargs("ABORT=%d", abort_k)) abort_k = 0;
        n_abort = 0; n_err = 0;
        if (!$value$plusargs("VEC=%s", vecfile)) vecfile = "vectors_enc.hex";
        rlat  = $test$plusargs("RLAT");
        quiet = $test$plusargs("QUIET");
        for (k = 0; k < 64; k = k + 1) hist_w[k] = 0;
        for (k = 0; k < 16; k = k + 1) hist_c[k] = 0;
        for (k = 0; k < 256; k = k + 1) vec[k] = {736{1'b1}};   // sentinel: X does not exist in 2-state sims
        $readmemh(vecfile, vec);
        nvec = 0; while (nvec < 256 && vec[nvec] !== {736{1'b1}}) nvec = nvec + 1;
        $display("CONFIG mode=%0d lat=%0d rlat=%0d seed=%0d sessions=%0d pick=%0d vectors=%0d",
                 mode, lat, rlat, seed0, nsess, pick, nvec);
        n_ok = 0; n_ct_bad = 0; n_tag_bad = 0; n_key_bad = 0; n_j0_bad = 0; n_cmd_lost = 0;
        prev_ct = 0; prev_tag = 0;

        aresetn = 0; repeat (20) @(posedge aclk); aresetn = 1; repeat (5) @(posedge aclk);

        for (s = 0; s < nsess; s = s + 1) begin
            idx = (pick == 1) ? (($random(seed) & 32'h7fffffff) % nvec)
                : (pick == 2) ? 3 : (s % nvec);
            session(s, vec[idx]);
        end

        $display("RESULT mode=%0d lat=%0d rlat=%0d seed=%0d : %0d/%0d ok | CT bad %0d | TAG bad %0d | key stale %0d | J0 bad %0d | sessions w/ lost cmd %0d | aborted %0d | ERR %0d",
                 mode, lat, rlat, seed0, n_ok, nsess, n_ct_bad, n_tag_bad, n_key_bad, n_j0_bad, n_cmd_lost, n_abort, n_err);
        $write("HIST wrapper:"); for (k = 0; k < 37; k = k + 1) $write(" %0d:%0d", k, hist_w[k]); $write("\n");
        $write("HIST core   :"); for (k = 0; k < 12; k = k + 1) $write(" %0h:%0d", k, hist_c[k]); $write("\n");
        $finish;
    end

    initial begin #200_000_000; $display("GLOBAL TIMEOUT"); $finish; end
endmodule
