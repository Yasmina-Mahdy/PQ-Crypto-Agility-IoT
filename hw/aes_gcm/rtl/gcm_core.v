//======================================================================
//
// gcm_core.v
// ----------
// Galois Counter Mode core for AES.
//
//
// Author: Joachim Strombergson
// Copyright (c) 2016, Secworks Sweden AB
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or
// without modification, are permitted provided that the following
// conditions are met:
//
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in
//    the documentation and/or other materials provided with the
//    distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
// COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
// INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
// BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
// LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
// CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
// ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
//======================================================================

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
                output wire [127 : 0] tag_out
               );

  //----------------------------------------------------------------
  // Internal constant and parameter definitions.
  //----------------------------------------------------------------
  localparam CTRL_IDLE       = 4'h0;
  localparam CTRL_INIT       = 4'h1;
  localparam CTRL_NEXT       = 4'h2;  // (unused - kept for label continuity)
  localparam CTRL_DONE       = 4'h3;  // fire AES(K, J0) for tag mask
  localparam CTRL_WAIT_AES   = 4'h4;  // idle between blocks, waiting for NEXT/DONE
  localparam CTRL_WAIT_GH    = 4'h5;  // waiting for GHASH to finish
  localparam CTRL_WAIT_H     = 4'h6;  // waiting for H = AES(key, 0)
  localparam CTRL_WAIT_BLOCK = 4'h7;  // waiting for AES(key, Ji) for data block
  localparam CTRL_WAIT_TAG   = 4'h8;  // waiting for AES(key, J0) for tag mask
  localparam CTRL_WAIT_LEN_GH = 4'h9; // waiting for GHASH to process length block
  localparam CTRL_GHASH_INIT  = 4'ha; // one-cycle hold: fire ghash_init with registered H
  localparam CTRL_KS_SETTLE   = 4'hb; // one settle cycle after key_ready before aes_next


  //----------------------------------------------------------------
  // Registers including update variables and write enable.
  //----------------------------------------------------------------
  reg [127 : 0] ctr_reg;
  reg [127 : 0] ctr_new;
  reg           ctr_we;

  reg [127 : 0] j0_reg;          // saves J0 = nonce at INIT time for final tag mask

  reg [127 : 0] tag_final_reg;   // holds ghash_y XOR AES(K,J0) after CTRL_WAIT_LEN_GH
  reg [127 : 0] ek_j0_reg;       // saves AES(K,J0) result until GHASH length block done
  reg           tag_ready_reg;   // set when full tag computation is complete
  reg [127 : 0] h_saved_reg;     // registered copy of H = AES(K,0), used by CTRL_GHASH_INIT

  reg [3 : 0]   gcm_ctrl_reg;
  reg [3 : 0]   gcm_ctrl_new;
  reg           gcm_ctrl_we;
  reg  aes_done_reg;
  reg  aes_done_new;
  reg  aes_done_we;
  reg ghash_init_reg;

  // --- Declarations added only to fix "not declared" errors (no logic changed) ---
  reg           ctr_next;
  reg           ghash_init;
  reg           ghash_next;
  wire          ghash_ready;
  reg  [127:0]  ghash_h0;
  reg  [127:0]  ghash_h0_reg;
  reg  [127:0]  ghash_x;
  wire [127:0]  ghash_y;
  // -------------------------------------------------------------------------------
  
  reg aes_started_reg;
  reg aes_started_new;
  reg aes_started_we;
  


  //----------------------------------------------------------------
  // Wires.
  //----------------------------------------------------------------
  reg            aes_init;
  reg            aes_next;
  wire           aes_ready;
  wire           aes_valid;
  wire [127:0] aes_result;
  wire aes_result_ready;

  reg ctr_init;

  //----------------------------------------------------------------
  // Concurrent connectivity for ports etc.
  //----------------------------------------------------------------
  // We will only use the AES core for encryption. We hardwire
  // the operation. This will allow the synthesis tool to remove
  // the decryption datapath.
  wire [127:0] zero_block;
  assign zero_block = 128'h0;

  reg block_sel;
  reg block_sel_j0;   // 1 = AES block input is j0_reg (for tag mask in CTRL_DONE/WAIT_TAG)

  wire [127:0] keystream;
  assign keystream  = aes_result;
  wire [127:0] ciphertext;
  // Bytes beyond blen are zero, both on the output and into GHASH
  // (GCM pads the last partial block with zeros).
  wire [4 : 0]   blen_eff  = ((blen == 5'd0) || (blen > 5'd16)) ? 5'd16 : blen;
  wire [127 : 0] blen_mask = {128{1'b1}} << {(5'd16 - blen_eff), 3'b000};
  wire [63 : 0]  blen_bits = {56'h0, blen_eff, 3'b000};

  // Bit counts for the final GHASH length block len(A) || len(C).
  reg [63 : 0]   aad_bits_reg;
  reg [63 : 0]   ct_bits_reg;

  assign ciphertext = (block_in ^ keystream) & blen_mask;
  assign block_out  = ciphertext;

  assign ready       = aes_ready;
  assign valid       = aes_valid;
  assign tag_correct = 1'b0;
  assign tag_ready   = tag_ready_reg;
  assign tag_out     = tag_final_reg;
  // Commands are only accepted in CTRL_IDLE (INIT) and CTRL_WAIT_AES
  // (INIT/NEXT/DONE). Any other state is busy; a command arriving then is lost.
  // ghash_init_reg: the registered GHASH init (loads H) is still one cycle
  // behind CTRL_GHASH_INIT; a NEXT in that cycle would hash with a stale H.
  assign busy        = !((gcm_ctrl_reg == CTRL_IDLE) || (gcm_ctrl_reg == CTRL_WAIT_AES))
                       || ghash_init_reg;
  assign in_session  = (gcm_ctrl_reg == CTRL_WAIT_AES);

  // Standard GCM counter scheme:
  //   J0 = IV||0x00000001  - loaded into ctr_reg via nonce, saved to j0_reg, used as tag mask
  //   J1 = IV||0x00000002  - first data block  (ctr_reg + 1 = ctr_inc)
  //   J2 = IV||0x00000003  - second data block (ctr_reg + 1 after first increment), etc.
  // Only the lower 32 bits of the counter field increment (NIST SP 800-38D §6.2).
  wire [127:0] ctr_inc;
  assign ctr_inc = {ctr_reg[127:32], ctr_reg[31:0] + 32'h1};

  // AES block input priority: J0 (tag) > data counter (CTR) > zero (H)
  wire [127:0] aes_block_in;
  assign aes_block_in = block_sel_j0 ? j0_reg
                      : block_sel    ? ctr_inc
                      :                128'h0;


  //----------------------------------------------------------------
  // Core instantiations.
  //----------------------------------------------------------------
  aes_core aes(
               .clk(clk),
               .reset_n(reset_n),

               .init(aes_init),
               .next(aes_next),
               .ready(aes_ready),

               .key(key),
               .keylen(keylen),

               .block(aes_block_in),
               .result(aes_result),
               .result_valid(aes_valid)
              );


  gcm_ghash ghash(
                .clk(clk),
                .reset_n(reset_n),
                .init(ghash_init_reg),
                .next(ghash_next),
                .ready(ghash_ready),
                .h(ghash_h0_reg),
                .block(ghash_x),
                .y(ghash_y)
  );


  //----------------------------------------------------------------
  // reg_update
  //
  // Update functionality for all registers in the core.
  // All registers are positive edge triggered with synchronous
  // active low reset.
  //----------------------------------------------------------------
  always @ (posedge clk)
    begin : reg_update
      integer i;

      if (!reset_n)
        begin
          ctr_reg         <= 128'h0;
          aad_bits_reg    <= 64'h0;
          ct_bits_reg     <= 64'h0;
          j0_reg          <= 128'h0;
          tag_final_reg   <= 128'h0;
          ek_j0_reg       <= 128'h0;
          tag_ready_reg   <= 1'b0;
          h_saved_reg     <= 128'h0;
          ghash_init_reg  <= 1'b0;
          ghash_h0_reg    <= 128'h0;
          gcm_ctrl_reg    <= CTRL_IDLE;
          aes_done_reg    <= 1'b0;
          aes_started_reg <= 1'b0;
        end
      else
        begin
          // Register ghash_init and ghash_h0 together - same 1-cycle delay
          // ensures gcm_ghash sees init=1 and the correct H simultaneously.
          // Without registering both, ghash_h0 reverts to 0 the cycle after
          // CTRL_GHASH_INIT, so h_reg would load 0 instead of the real H.
          ghash_init_reg <= ghash_init;
          ghash_h0_reg   <= ghash_h0;
          if (ctr_we)
            ctr_reg <= ctr_new;

          if (ctr_init)
            j0_reg <= nonce;

          if (ctr_init)
            begin
              aad_bits_reg <= 64'h0;
              ct_bits_reg  <= 64'h0;
            end
          else if ((gcm_ctrl_reg == CTRL_WAIT_AES) && next)
            begin
              if (aad)
                aad_bits_reg <= aad_bits_reg + blen_bits;
              else
                ct_bits_reg  <= ct_bits_reg + blen_bits;
            end

          if (gcm_ctrl_we)
            gcm_ctrl_reg <= gcm_ctrl_new;
            
          if (aes_done_we) 
            aes_done_reg <= aes_done_new;
            
          if (aes_started_we) 
            aes_started_reg <= aes_started_new;

          if (gcm_ctrl_reg == CTRL_DONE)
            tag_ready_reg <= 1'b0;
          else if (gcm_ctrl_reg == CTRL_WAIT_LEN_GH && ghash_ready)
            begin
              tag_final_reg <= ghash_y ^ ek_j0_reg;
              tag_ready_reg <= 1'b1;
            end

          if (gcm_ctrl_reg == CTRL_WAIT_TAG && aes_result_ready)
            ek_j0_reg <= aes_result;

          // Latch H into a register so CTRL_GHASH_INIT drives ghash_h0 from
          // a registered source - avoids long combinatorial path from AES output
          // directly into gcm_ghash setup pin (timing failure on hardware).
          if (gcm_ctrl_reg == CTRL_WAIT_H && aes_result_ready)
            h_saved_reg <= aes_result;

        end
    end // reg_update


  //----------------------------------------------------------------
  // ctr_logic
  //----------------------------------------------------------------
  always @*
    begin : ctr_logic
      ctr_new = 128'h0;
      ctr_we  = 0;

      if (ctr_init)
        begin
          ctr_new = nonce;
          ctr_we  = 1;
        end

      if (ctr_next)
        begin
          // NIST GCM: only the lower 32 bits of the counter field increment.
          ctr_new = {ctr_reg[127 : 32], ctr_reg[31 : 0] + 1'b1};
          ctr_we  = 1;
        end
    end // ctr_logic

// aes_handshake

    always @*
    begin : aes_handshake
      aes_started_new = aes_started_reg;
      aes_started_we  = 0;
    
      if (aes_next || aes_init)
        begin
          aes_started_new = 1'b0;   // just issued a new op - don't trust old valid
          aes_started_we  = 1'b1;
        end
      else if (!aes_ready)
        begin
          aes_started_new = 1'b1;   // core genuinely dropped ready => new op running
          aes_started_we  = 1'b1;
        end
    end

   assign aes_result_ready = aes_valid && aes_started_reg;

  //----------------------------------------------------------------
  // gcm_core_ctrl_fsm
  //----------------------------------------------------------------
  always @*
  begin : gcm_core_ctrl_fsm
    aes_init     = 0;
    aes_next     = 0;
    ctr_init     = 0;
    ctr_next     = 0;
    ghash_init   = 0;
    ghash_next   = 0;
    block_sel    = 0;
    block_sel_j0 = 0;
    aes_done_new = aes_done_reg;
    aes_done_we  = 0;
    ghash_h0     = 128'h0;
    ghash_x      = 128'h0;
    gcm_ctrl_new = CTRL_IDLE;
    gcm_ctrl_we  = 0;

   case (gcm_ctrl_reg)
    
      CTRL_IDLE:
        begin
          if (init)
            begin
              aes_init     = 1;
              ctr_init     = 1;
              // Assert ghash_init=1 here AND hold it through CTRL_INIT so the
              // GHASH reset is stable for the full key schedule (~17 cycles).
              // One-cycle pulse in CTRL_GHASH_INIT alone is too short on hardware.
              // y_reg and h_reg clear each cycle via direct reset in gcm_ghash.v.
              // CTRL_GHASH_INIT reloads h_reg with correct H after key schedule.
              ghash_init   = 1;
              gcm_ctrl_new = CTRL_INIT;
              gcm_ctrl_we  = 1;
            end
        end

      CTRL_INIT:
        begin
          ghash_init = 1;   // hold reset for entire key schedule duration
          if (aes_ready)
            begin
              // Do NOT fire aes_next yet. Go to CTRL_KS_SETTLE for one cycle
              // to let key_mem registered outputs propagate on hardware.
              // Vivado may implement key_mem as distributed RAM with 1-cycle
              // read latency - firing aes_next immediately causes the encipher
              // block to read stale round keys on the first post-keyschedule use.
              gcm_ctrl_new = CTRL_KS_SETTLE;
              gcm_ctrl_we  = 1;
            end
        end

      CTRL_KS_SETTLE:
        begin
          // One settle cycle - key_mem outputs now stable.
          // Fire aes_next here to start H = AES(K, 0) computation.
          block_sel    = 0;
          aes_next     = 1;
          gcm_ctrl_new = CTRL_WAIT_H;
          gcm_ctrl_we  = 1;
        end
    
      CTRL_WAIT_H:
        begin
          if (aes_result_ready)
            begin
              // H is valid. Latch it into h_saved_reg (via reg_update) this cycle,
              // then let CTRL_GHASH_INIT fire ghash_init from the registered value
              // next cycle. This avoids a long combinatorial path from aes_result
              // (AES output) directly into gcm_ghash's setup pin - the root cause
              // of GHASH not resetting correctly on hardware between sessions.
              gcm_ctrl_new = CTRL_GHASH_INIT;
              gcm_ctrl_we  = 1;
            end
        end

      CTRL_GHASH_INIT:
        begin
          // h_saved_reg now holds H (registered from last cycle).
          // Fire ghash_init with h_saved_reg - clean registered source,
          // timing closure guaranteed. Resets y_reg=0 and loads h_reg=H.
          ghash_h0     = h_saved_reg;
          ghash_init   = 1;
          gcm_ctrl_new = CTRL_WAIT_AES;
          gcm_ctrl_we  = 1;
        end
    
      CTRL_WAIT_AES:                      // idle, waiting for host's NEXT/DONE
        begin
          // INIT here restarts: a session abandoned without DONE must not
          // lock out the next key/IV (previously INIT was ignored here and the
          // core kept the old key schedule until a DONE arrived).
          if (init)
            begin
              aes_init     = 1;
              ctr_init     = 1;
              ghash_init   = 1;
              gcm_ctrl_new = CTRL_INIT;
              gcm_ctrl_we  = 1;
            end
          else if (next && aad)
            begin
              // AAD block: GHASH(block_in) only; no AES, counter unchanged.
              ghash_x      = block_in & blen_mask;
              ghash_next   = 1;
              gcm_ctrl_new = CTRL_WAIT_GH;
              gcm_ctrl_we  = 1;
            end
          else if (next)
            begin
              block_sel    = 1;
              aes_next     = 1;           // actually run AES on ctr_reg now
              gcm_ctrl_new = CTRL_WAIT_BLOCK;
              gcm_ctrl_we  = 1;
            end
          else if (done)
            begin
              gcm_ctrl_new = CTRL_DONE;
              gcm_ctrl_we  = 1;
            end
        end
    
      CTRL_WAIT_BLOCK:
        begin
          // FIX: hold block_sel=1 for ALL cycles in this state, not just on aes_result_ready.
          // block_sel is a combinatorial signal that selects ctr_reg vs zero_block as the
          // AES block input. Without this, it defaults to 0 every cycle ? AES encrypts
          // zero_block ? result = H = AES(key,0) instead of AES(key,ctr_reg).
          block_sel = 1;
          if (aes_result_ready)
            begin
              block_sel    = 1;
              // GHASH always runs over the ciphertext: block_out when
              // encrypting (enc_dec=1), block_in when decrypting (enc_dec=0).
              ghash_x      = enc_dec ? block_out : (block_in & blen_mask);
              ghash_next   = 1;
              ctr_next     = 1;
              gcm_ctrl_new = CTRL_WAIT_GH;
              gcm_ctrl_we  = 1;
            end
        end
    
      CTRL_WAIT_GH:
        begin
          if (ghash_ready)
            begin
              gcm_ctrl_new = CTRL_WAIT_AES;  // back to waiting for next/done - NOT IDLE
              gcm_ctrl_we  = 1;
            end
        end
    
      CTRL_DONE:
        begin
          // Fire AES on J0 (saved at INIT time) to produce the tag mask E(K, J0).
          // tag = GHASH(H, AAD, CT) XOR E(K, J0) - the XOR is done in reg_update
          // once AES finishes in CTRL_WAIT_TAG.
          block_sel_j0 = 1;
          aes_next     = 1;
          gcm_ctrl_new = CTRL_WAIT_TAG;
          gcm_ctrl_we  = 1;
        end

      CTRL_WAIT_TAG:
        begin
          // Hold J0 as AES block input for all ~71 cycles of computation.
          // When AES(K,J0) finishes: save result in ek_j0_reg (via reg_update),
          // then feed the GCM length block to GHASH.
          // For 1 block, no AAD: length block = {len(AAD)=0, len(CT)=128 bits}
          //   = {64'h0000_0000_0000_0000, 64'h0000_0000_0000_0080}
          block_sel_j0 = 1;
          if (aes_result_ready)
            begin
              ghash_x      = {aad_bits_reg, ct_bits_reg};  // len(A) || len(C) in bits
              ghash_next   = 1;
              gcm_ctrl_new = CTRL_WAIT_LEN_GH;
              gcm_ctrl_we  = 1;
            end
        end

      CTRL_WAIT_LEN_GH:
        begin
          // Wait for GHASH to finish multiplying the length block.
          // reg_update computes tag_final_reg = ghash_y ^ ek_j0_reg and sets tag_ready_reg.
          if (ghash_ready)
            begin
              gcm_ctrl_new = CTRL_IDLE;
              gcm_ctrl_we  = 1;
            end
        end

      default:
        begin
    end

endcase
  end

endmodule // gcm_core

//======================================================================
// EOF gcm_core.v
//======================================================================