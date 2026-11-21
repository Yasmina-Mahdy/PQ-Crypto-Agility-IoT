//======================================================================
// gcm_gmul.v
//
// Combinational 128x128 multiplier in GF(2^128) for GHASH (NIST SP 800-38D,
// bit order as in gcm_ghash.v): z = x * h.  One result per clock cycle when
// placed in the GHASH feedback loop.  Same algorithm as the 8-bit-per-cycle
// serial version in gcm_ghash.v, fully unrolled:
//   z = 0; v = h;
//   for i = 0..127: if (x[127-i]) z ^= v;  v = v>>1 ^ (v[0] ? E1<<120 : 0)
// V_i = h * alpha^i is a linear function of h only, so it is the same for
// every block of a session (h is static during a session).
//======================================================================
`default_nettype none

module gcm_gmul(
                input  wire [127:0] x,
                input  wire [127:0] h,
                output wire [127:0] z
               );

  // v[i] = h * alpha^i
  wire [127:0] v [0:127];
  assign v[0] = h;

  genvar i;
  generate
    for (i = 1; i < 128; i = i + 1) begin : vgen
      assign v[i] = (v[i-1] >> 1) ^ (128'he1000000000000000000000000000000 & {128{v[i-1][0]}});
    end
  endgenerate

  // partial products
  wire [127:0] pp [0:127];
  generate
    for (i = 0; i < 128; i = i + 1) begin : ppgen
      assign pp[i] = v[i] & {128{x[127-i]}};
    end
  endgenerate

  // XOR reduction as a balanced tree (written as a loop over a flat array
  // so the tools can build the shallowest XOR structure)
  reg [127:0] acc;
  integer k;
  always @* begin
    acc = 128'h0;
    for (k = 0; k < 128; k = k + 1) acc = acc ^ pp[k];
  end
  assign z = acc;

endmodule // gcm_gmul

// Restore the default so `default_nettype none above does not leak into files
// compiled after this one (generated netlists in a global block-design synthesis).
`default_nettype wire
