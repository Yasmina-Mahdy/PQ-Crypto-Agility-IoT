// =====================================================================
// SHA3_v2 - staged version.  Permute.v is UNCHANGED, ports are unchanged.
//
// Your stages are all still here, minus IDLE and DONE:
//
//        RD  ->  PAD  ->  PERMUTE  ->  OUTPUT  ->  (back to RD)
//
// but they are now PIPELINE STAGES: each stage has its own state register and
// its own storage, so several messages can sit in different stages at once:
//
//   RD       collects the words of the next block into ibuf (1 word/cycle).
//            It keeps accepting WHILE an older message is in PERMUTE / OUTPUT.
//   PAD      one cycle: pads the block sitting in ibuf (pad byte + final 0x80
//            bit + zero fill).  Only the LAST block of a message passes through
//            PAD; full blocks go RD -> FULL directly.
//   FULL     the finished block waits here until the sponge stage takes it
//            (ready is low meanwhile).
//   PERMUTE  the sponge stage: LOAD (XOR the block into data_reg) -> Permute ->
//            if more squeeze blocks are needed, permute again, else take the next
//            block.  A waiting block is loaded in the very cycle the previous
//            permutation finishes, so Permute never sits idle.
//   OUTPUT   when a permutation of a squeeze phase finishes, the rate lanes are
//            captured in obuf and streamed out 1 lane/cycle WHILE the sponge stage
//            is already permuting the next squeeze block / the next message.
//   (DONE is gone: the state is not cleared, `fresh` makes the next message start
//    from zero.  IDLE is gone: RD itself waits for words.)
//
// CONVENTIONS (must match the driver / AXI wrapper):
//   * Words are little-endian (message byte 0 in in_data[7:0]).
//   * Every word except the last is a full 8-byte word, in_isLast = 0.
//   * The LAST word has in_isLast = 1 and last_word_bytes = number of valid bytes
//     in it, 0..7.  A message whose length is a multiple of 8 bytes (incl. the empty
//     message) ends with an EMPTY last word (last_word_bytes = 0).  Unused upper
//     bytes of the last word are masked in hardware.  With this convention the
//     padding always fits in the current block (no "extra" block needed).
//   * num_lanes / pad_bytes / out_lanes must be stable while the words of one
//     message are being sent; they are latched per block.
//   * num_lanes <= 21, out_lanes >= 1 (max 127, 7 bits).  rate_bytes is unused.
//   * No output back-pressure (as before).
// =====================================================================
module SHA3_v2(
	input clk,
	input rst_n,
	input is_valid,
	input [63:0] in_data,
	input in_isLast,
	input [9:0] rate_bytes,
	input [4:0] num_lanes,
	input [7:0] pad_bytes,
	input [6:0] out_lanes,
	input [2:0] last_word_bytes,
	output wire ready,
	output reg out_valid,
	output reg [63:0] out_data
);

// ===============================================================
// Parameter & Integer Declaration
// ===============================================================
integer j;

// input side: the old RD and PAD (+ FULL = block finished, waiting for the sponge stage)
localparam RD   = 2'd0;
localparam PAD  = 2'd1;
localparam FULL = 2'd2;

// sponge side: LOAD = waiting for / loading a block, PERMUTE = Permute is running
localparam LOAD    = 1'b0;
localparam PERMUTE = 1'b1;

// output side
localparam O_NONE = 1'b0;      // nothing to stream
localparam OUTPUT = 1'b1;      // streaming a captured block

localparam [63:0] TOPBIT = 64'h8000000000000000;

//================================================================
// Wire & Reg Declaration
//================================================================
reg [1:0]  in_cs, in_ns;       // RD / PAD / FULL
reg        sp_cs, sp_ns;       // LOAD / PERMUTE
reg        out_cs, out_ns;     // O_NONE / OUTPUT

// ---- RD / PAD stage storage ----
reg [63:0] ibuf [0:20];        // raw words of the block being collected
reg [4:0]  icnt;               // next lane to write in ibuf
reg        b_last;             // block is the last of its message
reg [2:0]  b_lwb;              // last_word_bytes
reg [4:0]  b_cnt;              // lane index of the last word written
reg [4:0]  b_nl;               // num_lanes of this block's message
reg [7:0]  b_pad;              // pad_bytes
reg [6:0]  b_ol;               // out_lanes

// ---- PERMUTE stage storage ----
reg [63:0] data_reg [0:24];    // the sponge state (same name as before)
reg        perm_start;
wire       perm_done;
wire [63:0] permute_out [0:24];
reg        fresh;              // state holds no message: next block XORs into zero
reg        s_last;             // block in Permute is the message's last absorb block
reg [4:0]  s_nl;               // num_lanes of the message in Permute
reg [6:0]  s_rem;              // output lanes still to be produced (incl. current block)

// ---- OUTPUT stage storage ----
reg [63:0] obuf [1:20];        // lanes 1..20 of the block being streamed (lane 0 goes straight out)
reg [4:0]  o_idx;
reg [4:0]  o_left;

//================================================================
// Permute  (unchanged)
//================================================================
Permute u_permute(
	.clk(clk),
	.rst_n(rst_n),
	.start(perm_start),
	.state_in_0(data_reg[0]),
	.state_in_1(data_reg[1]),
	.state_in_2(data_reg[2]),
	.state_in_3(data_reg[3]),
	.state_in_4(data_reg[4]),
	.state_in_5(data_reg[5]),
	.state_in_6(data_reg[6]),
	.state_in_7(data_reg[7]),
	.state_in_8(data_reg[8]),
	.state_in_9(data_reg[9]),
	.state_in_10(data_reg[10]),
	.state_in_11(data_reg[11]),
	.state_in_12(data_reg[12]),
	.state_in_13(data_reg[13]),
	.state_in_14(data_reg[14]),
	.state_in_15(data_reg[15]),
	.state_in_16(data_reg[16]),
	.state_in_17(data_reg[17]),
	.state_in_18(data_reg[18]),
	.state_in_19(data_reg[19]),
	.state_in_20(data_reg[20]),
	.state_in_21(data_reg[21]),
	.state_in_22(data_reg[22]),
	.state_in_23(data_reg[23]),
	.state_in_24(data_reg[24]),

	.state_out_0(permute_out[0]),
	.state_out_1(permute_out[1]),
	.state_out_2(permute_out[2]),
	.state_out_3(permute_out[3]),
	.state_out_4(permute_out[4]),
	.state_out_5(permute_out[5]),
	.state_out_6(permute_out[6]),
	.state_out_7(permute_out[7]),
	.state_out_8(permute_out[8]),
	.state_out_9(permute_out[9]),
	.state_out_10(permute_out[10]),
	.state_out_11(permute_out[11]),
	.state_out_12(permute_out[12]),
	.state_out_13(permute_out[13]),
	.state_out_14(permute_out[14]),
	.state_out_15(permute_out[15]),
	.state_out_16(permute_out[16]),
	.state_out_17(permute_out[17]),
	.state_out_18(permute_out[18]),
	.state_out_19(permute_out[19]),
	.state_out_20(permute_out[20]),
	.state_out_21(permute_out[21]),
	.state_out_22(permute_out[22]),
	.state_out_23(permute_out[23]),
	.state_out_24(permute_out[24]),
	.done(perm_done)
);

//================================================================
// Shared decode signals
//================================================================
assign ready = (in_cs == RD);                      // RD keeps accepting while older messages permute / output

wire        accept   = is_valid && (in_cs == RD);  // a word is taken this cycle
wire [63:0] lmask    = (64'h1 << {last_word_bytes, 3'b000}) - 64'h1;
wire        blk_full = (in_cs == FULL);            // a finished block waits for the sponge stage

// Permute just finished (perm_start high on the first PERMUTE cycle = stale done, ignore it)
wire        pd       = (sp_cs == PERMUTE) && !perm_start && perm_done;
wire        sq_more  = pd && s_last && (s_rem > s_nl);    // another squeeze block is needed
wire        sq_fin   = pd && s_last && !(s_rem > s_nl);   // message finished, state is dead
wire        cont     = pd && !s_last;                     // more blocks of this message follow
wire        load_now = blk_full && ((sp_cs == LOAD) || cont || sq_fin);
wire        base_zero = (sp_cs == LOAD) ? fresh : sq_fin;
wire [4:0]  take     = (s_rem > s_nl) ? s_nl : s_rem[4:0];     // lanes in the block being captured

// ---- PAD stage: the block in ibuf with padding applied (ibuf lanes 0..20) ----
wire [63:0] padw = {56'b0, b_pad} << {b_lwb, 3'b000};
wire [63:0] padded [0:20];
// ---- PERMUTE stage: next sponge state = (previous state or 0) ^ ibuf block, all lanes, 1 cycle ----
wire [63:0] ld [0:24];
genvar g;
generate
	for (g = 0; g < 25; g = g + 1) begin : G_LD
		wire [63:0] base = base_zero ? 64'b0
		                 : ((sp_cs == LOAD) ? data_reg[g] : permute_out[g]);
		if (g < 21) begin : G_IN
			// PAD: lanes after the last word become 0, pad byte right behind the last data
			// byte, final bit in the last rate lane (they XOR together if it is the same lane)
			wire [63:0] keep = (g > b_cnt) ? 64'b0 : ibuf[g];
			assign padded[g] = keep ^ ((g == b_cnt)       ? padw   : 64'b0)
			                        ^ ((g == b_nl - 5'd1) ? TOPBIT : 64'b0);
			assign ld[g] = base ^ ((g < b_nl) ? ibuf[g] : 64'b0);
		end
		else begin : G_NOIN
			assign ld[g] = base;                 // capacity lanes 21..24 never get message data
		end
	end
endgenerate

//================================================================
// MAIN DESIGN
//================================================================

// ---------------- FSM state registers ----------------
always @(posedge clk or negedge rst_n) begin
	if (!rst_n) begin
		in_cs  <= RD;
		sp_cs  <= LOAD;
		out_cs <= O_NONE;
	end
	else begin
		in_cs  <= in_ns;
		sp_cs  <= sp_ns;
		out_cs <= out_ns;
	end
end

// ---------------- Next-state logic: purely combinational ----------------
always @(*) begin
	// RD / PAD / FULL
	in_ns = in_cs;
	case (in_cs)
		RD: begin
			if (accept) begin
				if (in_isLast)
					in_ns = PAD;                         // last word: pad it
				else if (icnt == num_lanes - 5'd1)
					in_ns = FULL;                        // full block: straight to the sponge stage
			end
		end
		PAD: in_ns = FULL;
		FULL: begin
			if (load_now)
				in_ns = RD;                              // sponge stage took it, collect the next block
		end
		default: in_ns = RD;
	endcase

	// LOAD / PERMUTE
	sp_ns = sp_cs;
	case (sp_cs)
		LOAD: begin
			if (blk_full)
				sp_ns = PERMUTE;                         // load happens this cycle, Permute starts next
		end
		PERMUTE: begin
			if (pd) begin
				if (sq_more || blk_full)
					sp_ns = PERMUTE;                     // next permutation starts right away
				else
					sp_ns = LOAD;
			end
		end
		default: sp_ns = LOAD;
	endcase

	// OUTPUT
	out_ns = out_cs;
	case (out_cs)
		O_NONE: begin
			if (pd && s_last)
				out_ns = OUTPUT;                         // a squeeze block was just captured
		end
		OUTPUT: begin
			if (!(pd && s_last) && o_left == 5'd0)
				out_ns = O_NONE;                         // last lane is on out_data this cycle
		end
		default: out_ns = O_NONE;
	endcase
end

// ---------------- RD / PAD stage datapath ----------------
always @(posedge clk or negedge rst_n) begin
	if (!rst_n) begin
		icnt   <= 5'd0;
		b_last <= 1'b0;
		b_lwb  <= 3'd0;
		b_cnt  <= 5'd0;
		b_nl   <= 5'd0;
		b_pad  <= 8'd0;
		b_ol   <= 7'd0;
	end
	else begin
		case (in_cs)
			RD: begin
				if (accept) begin
					ibuf[icnt] <= in_isLast ? (in_data & lmask) : in_data;
					if (in_isLast || icnt == num_lanes - 5'd1) begin
						icnt   <= 5'd0;
						b_last <= in_isLast;
						b_lwb  <= last_word_bytes;
						b_cnt  <= icnt;
						b_nl   <= num_lanes;
						b_pad  <= pad_bytes;
						b_ol   <= out_lanes;
					end
					else
						icnt <= icnt + 5'd1;
				end
			end
			PAD: begin
				for (j = 0; j < 21; j = j + 1)
					ibuf[j] <= padded[j];
			end
			default: ;
		endcase
	end
end

// ---------------- PERMUTE stage + OUTPUT stage datapath ----------------
always @(posedge clk or negedge rst_n) begin
	if (!rst_n) begin
		perm_start <= 1'b0;
		fresh      <= 1'b1;
		s_last     <= 1'b0;
		s_nl       <= 5'd0;
		s_rem      <= 7'd0;
		o_idx      <= 5'd0;
		o_left     <= 5'd0;
		out_valid  <= 1'b0;
		out_data   <= 64'd0;
		for (j = 0; j < 25; j = j + 1)
			data_reg[j] <= 64'd0;
	end
	else begin
		// ---- OUTPUT: stream the captured block, 1 lane per cycle ----
		if (out_cs == OUTPUT && o_left != 5'd0) begin
			out_data  <= obuf[o_idx];
			out_valid <= 1'b1;
			o_idx     <= o_idx + 5'd1;
			o_left    <= o_left - 5'd1;
		end
		else
			out_valid <= 1'b0;

		// ---- PERMUTE: load the waiting block and start Permute ----
		if (load_now) begin
			for (j = 0; j < 25; j = j + 1)
				data_reg[j] <= ld[j];
			perm_start <= 1'b1;
			fresh      <= 1'b0;
			s_last     <= b_last;
			s_nl       <= b_nl;
			if (b_last)
				s_rem <= b_ol;
		end

		if (sp_cs == PERMUTE) begin
			if (perm_start)
				perm_start <= 1'b0;
			else if (perm_done) begin
				if (!s_last) begin
					// absorb permutation finished; no next block yet -> keep the state, wait in LOAD
					if (!blk_full)
						for (j = 0; j < 25; j = j + 1)
							data_reg[j] <= permute_out[j];
				end
				else begin
					// squeeze block ready: lane 0 straight out, lanes 1..20 into obuf (OUTPUT stage)
					out_data  <= permute_out[0];
					out_valid <= 1'b1;
					o_idx     <= 5'd1;
					o_left    <= take - 5'd1;
					for (j = 1; j <= 20; j = j + 1)
						obuf[j] <= permute_out[j];

					if (s_rem > s_nl) begin
						// more output needed: permute the next squeeze block NOW,
						// while this one streams out of obuf
						for (j = 0; j < 25; j = j + 1)
							data_reg[j] <= permute_out[j];
						perm_start <= 1'b1;
						s_rem      <= s_rem - s_nl;
					end
					else if (!blk_full)
						fresh <= 1'b1;               // message done, state is dead
				end
			end
		end
	end
end

endmodule