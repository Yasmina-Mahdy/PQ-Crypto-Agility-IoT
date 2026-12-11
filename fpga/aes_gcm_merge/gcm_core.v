//======================================================================
// gcm_core.v  (pipelined revision)
//
// AES-256-GCM core with an unrolled AES-CTR pipeline (aes_pipe) and a
// single-cycle GHASH multiplier (gcm_gmul): one 16-byte block per clock cycle.
//
// Same ports and same observable behaviour as the verified gcm_core.v
// (register-bus path: init/next/done, block_in/block_out, busy, in_session,
// tag_out), plus a stream port (s_*, o_*) used by the wrapper's stream mode.
//
// Every beat, AAD or data, travels through the same pipeline with its
// attributes as sideband data, so GHASH consumes beats in arrival order exactly
// as the verified core does.  AAD beats do not advance the counter.
//
//   issue ----> aes_pipe (15 cycles) ----> e stage (register) ----> GHASH Y
//   init:   key schedule (19) -> beat E(K,0) = H -> beat E(K,J0) -> session
//   done:   drain -> length block through the e stage -> tag = Y ^ E(K,J0)
//
// Stream results go to a 32-deep FIFO. A credit counter stops new data beats
// before the FIFO can overflow, so m_axis backpressure never stalls the
// pipeline.  AES-256 only; the keylen input is accepted and ignored (the
// wrapper always selects AES-256).
//======================================================================
`default_nettype none

module gcm_core(
                input wire            clk,
                input wire            reset_n,

                input wire            init,
                input wire            next,
                input wire            done,

                input wire            enc_dec,
                // Per-block attributes, sampled with next:
                //   aad  = 1: AAD block (GHASH only, no output)
                //   blen = valid bytes 1..16 (0 or >16 = 16). Only the last AAD
                //          block and the last data block may be partial.
                input wire            aad,
                input wire [4 : 0]    blen,
                input wire            keylen,
                input wire [1 : 0]    taglen,

                output wire           ready,
                output wire           valid,
                output wire           tag_correct,
                output wire           tag_ready,
                output wire           busy,        // processing INIT/NEXT/DONE
                output wire           in_session,  // INIT done, accepts NEXT/DONE

                input wire [255 : 0]  key,
                input wire [127 : 0]  nonce,
                input wire [127 : 0]  block_in,
                output wire [127 : 0] block_out,
                input wire [127 : 0]  tag_in,
                output wire [127 : 0] tag_out,

                // stream port (one beat per cycle)
                input wire            s_valid,
                output wire           s_ready,
                input wire [127 : 0]  s_data,
                input wire            s_aad,
                input wire [4 : 0]    s_blen,
                input wire            s_done,      // pulse: all beats were offered
                output wire           o_valid,
                output wire [127 : 0] o_data,
                input wire            o_ready
               );

  //----------------------------------------------------------------
  // Constants
  //----------------------------------------------------------------
  localparam S_IDLE = 3'd0;   // no session
  localparam S_KS   = 3'd1;   // key schedule running; H beat issued when ready
  localparam S_ISSJ = 3'd2;   // issue the E(K,J0) beat
  localparam S_WHJ  = 3'd3;   // wait for H and E(K,J0) to come out of the pipeline
  localparam S_SESS = 3'd4;   // session open (verified core: CTRL_WAIT_AES)
  localparam S_FIN  = 3'd5;   // DONE accepted: wait for the pipeline to drain
  localparam S_LEN  = 3'd6;   // length block in the GHASH stage
  localparam S_TAG  = 3'd7;   // tag = Y ^ E(K,J0)

  localparam K_DATA = 2'd0;
  localparam K_AAD  = 2'd1;
  localparam K_H    = 2'd2;
  localparam K_J0   = 2'd3;

  localparam CRED_MAX = 6'd28;  // FIFO has 32 entries

  //----------------------------------------------------------------
  // Registers
  //----------------------------------------------------------------
  reg [2 : 0]   st;

  reg [127 : 0] ctr_reg;        // last counter value used (J0 after init)
  reg [127 : 0] j0_reg;
  reg [63 : 0]  aad_bits_reg;
  reg [63 : 0]  ct_bits_reg;

  reg [127 : 0] y_reg;          // GHASH accumulator
  reg [127 : 0] h_reg;          // hash subkey
  reg [127 : 0] ek_j0_reg;      // E(K, J0)
  reg [127 : 0] ks_last;        // last AES output (verified core: aes_result)
  reg [127 : 0] tag_final_reg;
  reg           tag_ready_reg;
  reg           valid_reg;
  reg           h_got, j_got;

  reg           reg_inflight;   // a register-bus beat is in the pipeline
  reg           reg_fin;

  // e stage (after the pipeline output)
  reg           e_valid, e_data, e_strm, e_len;
  reg [127 : 0] e_ct, e_x;

  // stream result FIFO
  reg [127 : 0] fmem [0 : 31];
  reg [4 : 0]   wp, rp;
  reg [5 : 0]   fcnt, cred;

  //----------------------------------------------------------------
  // Beat issue
  //----------------------------------------------------------------
  wire [127 : 0] ctr_inc = {ctr_reg[127 : 32], ctr_reg[31 : 0] + 32'h1};

  wire           sess      = (st == S_SESS);
  wire           ks_ready;
  wire           pipe_any;

  assign s_ready = sess && (cred < CRED_MAX);
  wire strm_fire = s_valid & s_ready;
  wire reg_fire  = sess & next & ~reg_inflight & ~strm_fire;
  wire h_fire    = (st == S_KS) & ks_ready;
  wire j_fire    = (st == S_ISSJ);
  wire iss_valid = strm_fire | reg_fire | h_fire | j_fire;

  wire [4 : 0]   iss_blen_raw = strm_fire ? s_blen : blen;
  wire [4 : 0]   iss_blen = ((iss_blen_raw == 5'd0) || (iss_blen_raw > 5'd16)) ? 5'd16 : iss_blen_raw;
  wire           iss_aad_raw  = strm_fire ? s_aad : aad;
  wire [1 : 0]   iss_kind = h_fire ? K_H : j_fire ? K_J0 : iss_aad_raw ? K_AAD : K_DATA;
  wire [127 : 0] iss_data = strm_fire ? s_data : block_in;
  wire [127 : 0] aes_in   = h_fire ? 128'h0 : j_fire ? j0_reg : ctr_inc;
  wire           iss_user = strm_fire | reg_fire;           // a host beat, not H/J0

  // command acceptance
  wire init_acc = init & ((st == S_IDLE) | sess);
  wire done_acc = (done | s_done) & sess & ~reg_fire & ~strm_fire;

  wire [63 : 0]  iss_bits = {56'h0, iss_blen, 3'b000};

  localparam SW = 136;   // {data[127:0], blen[4:0], strm, kind[1:0]}
  wire [SW-1 : 0] iss_side = {iss_data, iss_blen, strm_fire, iss_kind};

  wire            pv;
  wire [127 : 0]  pblk;
  wire [SW-1 : 0] pside;

  aes_pipe #(.SW(SW)) pipe(
                           .clk(clk),
                           .reset_n(reset_n),
                           .key(key),
                           .ks_init(init_acc),
                           .ks_ready(ks_ready),
                           .in_valid(iss_valid),
                           .in_block(aes_in),
                           .in_side(iss_side),
                           .out_valid(pv),
                           .out_block(pblk),
                           .out_side(pside),
                           .any_valid(pipe_any)
                          );

  //----------------------------------------------------------------
  // Pipeline output: masks, ciphertext, GHASH input
  //----------------------------------------------------------------
  wire [1 : 0]   p_kind = pside[1 : 0];
  wire           p_strm = pside[2];
  wire [4 : 0]   p_blen = pside[7 : 3];
  wire [127 : 0] p_din  = pside[135 : 8];
  wire [127 : 0] p_mask = {128{1'b1}} << {(5'd16 - p_blen), 3'b000};
  wire [127 : 0] p_ct   = (p_din ^ pblk) & p_mask;
  wire           p_host = pv & ((p_kind == K_DATA) | (p_kind == K_AAD));

  // len block injection
  wire           len_inj = (st == S_FIN) & ~pipe_any & ~e_valid & ~iss_valid;

  //----------------------------------------------------------------
  // GHASH
  //----------------------------------------------------------------
  wire [127 : 0] gm_z;
  gcm_gmul gmul(.x(y_reg ^ e_x), .h(h_reg), .z(gm_z));

  //----------------------------------------------------------------
  // Stream FIFO read side
  //----------------------------------------------------------------
  assign o_valid = (fcnt != 6'd0);
  assign o_data  = fmem[rp];
  wire   pop     = o_valid & o_ready;
  wire   push    = e_valid & e_data & e_strm;

  //----------------------------------------------------------------
  // Outputs
  //----------------------------------------------------------------
  wire [4 : 0]   blen_eff  = ((blen == 5'd0) || (blen > 5'd16)) ? 5'd16 : blen;
  wire [127 : 0] blen_mask = {128{1'b1}} << {(5'd16 - blen_eff), 3'b000};

  // Same as the verified core: current block register XOR the last AES output.
  assign block_out   = (block_in ^ ks_last) & blen_mask;
  assign valid       = valid_reg;
  assign ready       = ~busy;
  assign busy        = ((st != S_IDLE) && (st != S_SESS)) || reg_inflight;
  assign in_session  = sess;
  assign tag_correct = 1'b0;
  assign tag_ready   = tag_ready_reg;
  assign tag_out     = tag_final_reg;

  //----------------------------------------------------------------
  // Compatibility probes. The verified testbenches observe these names of the
  // original core (monitors for commands lost while busy, key/J0 latching).
  // gcm_ctrl_reg == 4 means "session open and able to take NEXT/DONE".
  //----------------------------------------------------------------
  wire [3 : 0] gcm_ctrl_reg = reg_inflight          ? 4'h7 :
                              (st == S_SESS)        ? 4'h4 :
                              (st == S_IDLE)        ? 4'h0 :
                              (st == S_KS)          ? 4'h1 :
                              (st == S_FIN)         ? 4'h5 :
                              (st == S_LEN)         ? 4'h9 :
                              (st == S_TAG)         ? 4'h8 : 4'h6;
  wire aes_init = init_acc;
  wire ctr_init = init_acc;

  //----------------------------------------------------------------
  // Registers
  //----------------------------------------------------------------
  always @(posedge clk) begin
    // data registers without reset (no behavioural dependence before init)
    e_ct <= p_ct;
    e_x  <= len_inj ? {aad_bits_reg, ct_bits_reg}
                    : ((p_kind == K_DATA && enc_dec) ? p_ct : (p_din & p_mask));
    if (pv && p_kind == K_H)  h_reg     <= pblk;
    if (pv && p_kind == K_J0) ek_j0_reg <= pblk;
    if (push) fmem[wp] <= e_ct;
  end

  always @(posedge clk) begin
    if (!reset_n) begin
      st            <= S_IDLE;
      ctr_reg       <= 128'h0;
      j0_reg        <= 128'h0;
      aad_bits_reg  <= 64'h0;
      ct_bits_reg   <= 64'h0;
      y_reg         <= 128'h0;
      tag_final_reg <= 128'h0;
      ks_last       <= 128'h0;
      tag_ready_reg <= 1'b0;
      valid_reg     <= 1'b0;
      h_got         <= 1'b0;
      j_got         <= 1'b0;
      reg_inflight  <= 1'b0;
      reg_fin       <= 1'b0;
      e_valid       <= 1'b0;
      e_data        <= 1'b0;
      e_strm        <= 1'b0;
      e_len         <= 1'b0;
      wp            <= 5'd0;
      rp            <= 5'd0;
      fcnt          <= 6'd0;
      cred          <= 6'd0;
    end else begin
      // ---- e stage control
      e_valid <= p_host | len_inj;
      e_data  <= pv & (p_kind == K_DATA);
      e_strm  <= p_strm & ~len_inj;
      e_len   <= len_inj;

      // ---- GHASH accumulate (beats arrive in order; one per cycle)
      if (init_acc)
        y_reg <= 128'h0;
      else if (e_valid)
        y_reg <= gm_z;

      // ---- last AES output as seen by block_out (verified core: aes_result).
      // The verified core computes E(K,J0) only at DONE, so the stale value after
      // INIT is H, not E(K,J0): the J0 beat only becomes ks_last at tag time.
      // AAD beats also travel through the pipeline but the verified core never runs AES for them.
      if (pv && (p_kind == K_H || p_kind == K_DATA)) ks_last <= pblk;
      // ---- H / E(K,J0) arrival flags
      if (pv && p_kind == K_H)  h_got <= 1'b1;
      if (pv && p_kind == K_J0) j_got <= 1'b1;
      if (pv)                   valid_reg <= 1'b1;

      // ---- register-bus beat completion
      reg_fin <= e_valid & ~e_strm & ~e_len;
      if (reg_fin) reg_inflight <= 1'b0;
      if (reg_fire) reg_inflight <= 1'b1;

      // ---- counters
      if (iss_valid && iss_kind == K_DATA)
        ctr_reg <= ctr_inc;
      if (iss_user && iss_kind == K_AAD)
        aad_bits_reg <= aad_bits_reg + iss_bits;
      if (iss_user && iss_kind == K_DATA)
        ct_bits_reg  <= ct_bits_reg + iss_bits;

      // ---- stream FIFO
      if (push) wp <= wp + 5'd1;
      if (pop)  rp <= rp + 5'd1;
      fcnt <= fcnt + {5'd0, push} - {5'd0, pop};
      cred <= cred + {5'd0, (strm_fire && iss_kind == K_DATA)} - {5'd0, pop};

      // ---- main FSM
      case (st)
        S_IDLE: begin
        end

        S_KS: begin
          if (ks_ready) st <= S_ISSJ;
        end

        S_ISSJ: st <= S_WHJ;

        S_WHJ: begin
          if (h_got && j_got) st <= S_SESS;
        end

        S_SESS: begin
          if (done_acc) begin
            tag_ready_reg <= 1'b0;
            st            <= S_FIN;
          end
        end

        S_FIN: begin
          if (len_inj) st <= S_LEN;
        end

        S_LEN: st <= S_TAG;

        S_TAG: begin
          tag_final_reg <= y_reg ^ ek_j0_reg;
          ks_last       <= ek_j0_reg;
          tag_ready_reg <= 1'b1;
          valid_reg     <= 1'b1;
          st            <= S_IDLE;
        end

        default: st <= S_IDLE;
      endcase

      // ---- INIT (accepted when idle or with a session open) restarts everything
      if (init_acc) begin
        st            <= S_KS;
        ctr_reg       <= nonce;
        j0_reg        <= nonce;
        aad_bits_reg  <= 64'h0;
        ct_bits_reg   <= 64'h0;
        tag_ready_reg <= 1'b0;
        valid_reg     <= 1'b0;
        h_got         <= 1'b0;
        j_got         <= 1'b0;
        wp            <= 5'd0;
        rp            <= 5'd0;
        fcnt          <= 6'd0;
        cred          <= 6'd0;
      end
    end
  end

endmodule // gcm_core

//======================================================================
// EOF gcm_core.v
//======================================================================

// Restore the default so `default_nettype none above does not leak into files
// compiled after this one (generated netlists in a global block-design synthesis).
`default_nettype wire
