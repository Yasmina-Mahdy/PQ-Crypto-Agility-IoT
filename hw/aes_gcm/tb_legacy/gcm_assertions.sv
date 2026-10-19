// ============================================================
// gcm_assertions.sv  —  SVA assertions + coverage for AES-GCM
// Instantiated inside tb_gcm_axi as u_assert.
// ============================================================
`timescale 1 ns / 1 ps

module gcm_assertions (
    input  wire         clk,
    input  wire         resetn,
    input  wire         awvalid, awready,
    input  wire         wvalid,  wready,
    input  wire         bvalid,  bready,
    input  wire         arvalid, arready,
    input  wire         rvalid,  rready,
    input  wire [5:0]   gcm_state,
    input  wire [3:0]   gcm_ctrl_reg,
    input  wire         aes_valid,
    input  wire         tag_ready,
    input  wire [127:0] ciphertext_latch,
    input  wire [127:0] tag_latch
);

    // ----------------------------------------------------------------
    // Helper wires for coverpoints (tools reject inline & in coverpoint)
    // ----------------------------------------------------------------
    wire aw_hs = awvalid & awready;
    wire  w_hs = wvalid  & wready;
    wire  b_hs = bvalid  & bready;
    wire ar_hs = arvalid & arready;
    wire  r_hs = rvalid  & rready;

    // ----------------------------------------------------------------
    // AXI handshake assertions
    // ----------------------------------------------------------------
    property p_awready_legal;
        @(posedge clk) disable iff (!resetn)
        awready |-> awvalid;
    endproperty
    AXI_AWREADY_LEGAL: assert property (p_awready_legal)
        else $error("ASSERT FAIL: awready without awvalid");

    property p_wready_legal;
        @(posedge clk) disable iff (!resetn)
        wready |-> wvalid;
    endproperty
    AXI_WREADY_LEGAL: assert property (p_wready_legal)
        else $error("ASSERT FAIL: wready without wvalid");

    property p_rvalid_stable;
        @(posedge clk) disable iff (!resetn)
        (rvalid && !rready) |=> rvalid;
    endproperty
    AXI_RVALID_STABLE: assert property (p_rvalid_stable)
        else $error("ASSERT FAIL: rvalid dropped before rready");

    property p_bvalid_stable;
        @(posedge clk) disable iff (!resetn)
        (bvalid && !bready) |=> bvalid;
    endproperty
    AXI_BVALID_STABLE: assert property (p_bvalid_stable)
        else $error("ASSERT FAIL: bvalid dropped before bready");

    // ----------------------------------------------------------------
    // GCM liveness — aes_valid must eventually deassert after rising
    // (confirms AES starts a new operation rather than stalling)
    // ----------------------------------------------------------------
    property p_aes_valid_clears;
        @(posedge clk) disable iff (!resetn)
        $rose(aes_valid) |-> ##[1:400] !aes_valid;
    endproperty
    AES_VALID_CLEARS: assert property (p_aes_valid_clears)
        else $error("ASSERT FAIL: aes_valid never cleared — AES stalled");

    // ----------------------------------------------------------------
    // tag_ready must eventually assert after aes_valid rises
    // (confirms full tag path: AES J0 + GHASH length block)
    // ----------------------------------------------------------------
    property p_tag_ready_follows;
        @(posedge clk) disable iff (!resetn)
        $rose(aes_valid) |-> ##[1:600] tag_ready;
    endproperty
    TAG_READY_FOLLOWS: assert property (p_tag_ready_follows)
        else $error("ASSERT FAIL: tag_ready never asserted after aes_valid");

    // ----------------------------------------------------------------
    // Coverage groups
    // ----------------------------------------------------------------
    covergroup cg_gcm_ctrl @(posedge clk);
        option.name = "gcm_ctrl_reg_states";
        cp_state: coverpoint gcm_ctrl_reg {
            bins IDLE        = {4'h0};
            bins INIT        = {4'h1};
            bins DONE        = {4'h3};
            bins WAIT_AES    = {4'h4};
            bins WAIT_GH     = {4'h5};
            bins WAIT_H      = {4'h6};
            bins WAIT_BLOCK  = {4'h7};
            bins WAIT_TAG    = {4'h8};
            bins WAIT_LEN_GH = {4'h9};
            bins GHASH_INIT  = {4'ha};
        }
        cp_aes_valid: coverpoint aes_valid {
            bins lo = {0};
            bins hi = {1};
        }
        cp_tag_ready: coverpoint tag_ready {
            bins lo = {0};
            bins hi = {1};
        }
    endgroup

    covergroup cg_axi_ops @(posedge clk);
        option.name = "axi_handshakes";
        cp_aw: coverpoint aw_hs { bins active = {1}; }
        cp_w:  coverpoint  w_hs { bins active = {1}; }
        cp_b:  coverpoint  b_hs { bins active = {1}; }
        cp_ar: coverpoint ar_hs { bins active = {1}; }
        cp_r:  coverpoint  r_hs { bins active = {1}; }
    endgroup

    cg_gcm_ctrl cg_ctrl;
    cg_axi_ops  cg_axi;

    initial begin
        cg_ctrl = new();
        cg_axi  = new();
    end

endmodule
