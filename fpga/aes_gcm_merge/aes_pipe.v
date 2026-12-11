//======================================================================
// aes_pipe.v
//
// Fully unrolled AES-256 encryption pipeline: one round per register stage,
// one new 16-byte block accepted every clock cycle, latency 15 cycles from
// the cycle in_valid/in_block are presented to the cycle out_valid/out_block
// are visible.  Contains the key schedule (aes_key_mem, 19 cycles, round keys
// held in registers) and its S-box.  AES-256 only.
//
// A sideband word travels with each block (no logic on it).
// The round functions are the ones in aes_encipher_block.v.
//======================================================================
`default_nettype none

module aes_pipe #(parameter SW = 8)
               (
                input  wire            clk,
                input  wire            reset_n,

                input  wire [255 : 0]  key,
                input  wire            ks_init,     // pulse: start key expansion
                output wire            ks_ready,    // 1 when round keys are valid

                input  wire            in_valid,
                input  wire [127 : 0]  in_block,
                input  wire [SW-1 : 0] in_side,

                output wire            out_valid,
                output wire [127 : 0]  out_block,
                output wire [SW-1 : 0] out_side,
                output wire            any_valid    // some block is inside the pipeline
               );

  //----------------------------------------------------------------
  // Round functions (same as aes_encipher_block.v)
  //----------------------------------------------------------------
  function automatic [7 : 0] gm2(input [7 : 0] op);
    begin
      gm2 = {op[6 : 0], 1'b0} ^ (8'h1b & {8{op[7]}});
    end
  endfunction

  function automatic [7 : 0] gm3(input [7 : 0] op);
    begin
      gm3 = gm2(op) ^ op;
    end
  endfunction

  function automatic [31 : 0] mixw(input [31 : 0] w);
    reg [7 : 0] b0, b1, b2, b3;
    reg [7 : 0] mb0, mb1, mb2, mb3;
    begin
      b0 = w[31 : 24];
      b1 = w[23 : 16];
      b2 = w[15 : 08];
      b3 = w[07 : 00];

      mb0 = gm2(b0) ^ gm3(b1) ^ b2      ^ b3;
      mb1 = b0      ^ gm2(b1) ^ gm3(b2) ^ b3;
      mb2 = b0      ^ b1      ^ gm2(b2) ^ gm3(b3);
      mb3 = gm3(b0) ^ b1      ^ b2      ^ gm2(b3);

      mixw = {mb0, mb1, mb2, mb3};
    end
  endfunction

  function automatic [127 : 0] mixcolumns(input [127 : 0] data);
    begin
      mixcolumns = {mixw(data[127 : 096]), mixw(data[095 : 064]),
                    mixw(data[063 : 032]), mixw(data[031 : 000])};
    end
  endfunction

  function automatic [127 : 0] shiftrows(input [127 : 0] data);
    reg [31 : 0] w0, w1, w2, w3;
    begin
      w0 = data[127 : 096];
      w1 = data[095 : 064];
      w2 = data[063 : 032];
      w3 = data[031 : 000];

      shiftrows = {{w0[31 : 24], w1[23 : 16], w2[15 : 08], w3[07 : 00]},
                   {w1[31 : 24], w2[23 : 16], w3[15 : 08], w0[07 : 00]},
                   {w2[31 : 24], w3[23 : 16], w0[15 : 08], w1[07 : 00]},
                   {w3[31 : 24], w0[23 : 16], w1[15 : 08], w2[07 : 00]}};
    end
  endfunction

  //----------------------------------------------------------------
  // Key schedule
  //----------------------------------------------------------------
  wire [1919 : 0] keys;
  wire [31 : 0]   ks_sboxw;
  wire [31 : 0]   ks_new_sboxw;

  aes_key_mem keymem(
                     .clk(clk),
                     .reset_n(reset_n),
                     .key(key),
                     .keylen(1'b1),
                     .init(ks_init),
                     .round(4'h0),
                     .round_key(),
                     .ready(ks_ready),
                     .sboxw(ks_sboxw),
                     .new_sboxw(ks_new_sboxw),
                     .keys_flat(keys)
                    );

  aes_sbox ks_sbox(.sboxw(ks_sboxw), .new_sboxw(ks_new_sboxw));

  //----------------------------------------------------------------
  // Pipeline: st[0] = block ^ rk0; st[r] = round r (r = 1..14)
  //----------------------------------------------------------------
  reg [127 : 0]    st [0 : 14];
  reg [SW-1 : 0]   sd [0 : 14];
  reg [14 : 0]     vld;

  always @(posedge clk) begin
    st[0] <= in_block ^ keys[127 : 0];
    sd[0] <= in_side;
    if (!reset_n)
      vld <= 15'h0;
    else
      vld <= {vld[13 : 0], in_valid};
  end

  genvar r;
  generate
    for (r = 1; r <= 14; r = r + 1) begin : rnd
      wire [127 : 0] prev = st[r-1];
      wire [31 : 0]  sb0, sb1, sb2, sb3;
      aes_sbox s0(.sboxw(prev[127 : 096]), .new_sboxw(sb0));
      aes_sbox s1(.sboxw(prev[095 : 064]), .new_sboxw(sb1));
      aes_sbox s2(.sboxw(prev[063 : 032]), .new_sboxw(sb2));
      aes_sbox s3(.sboxw(prev[031 : 000]), .new_sboxw(sb3));
      wire [127 : 0] sr = shiftrows({sb0, sb1, sb2, sb3});
      wire [127 : 0] nx = (r == 14) ? sr : mixcolumns(sr);

      always @(posedge clk) begin
        st[r] <= nx ^ keys[128*r +: 128];
        sd[r] <= sd[r-1];
      end
    end
  endgenerate

  assign out_valid = vld[14];
  assign out_block = st[14];
  assign out_side  = sd[14];
  assign any_valid = |vld;

endmodule // aes_pipe

// Restore the default so `default_nettype none above does not leak into files
// compiled after this one (generated netlists in a global block-design synthesis).
`default_nettype wire
