// =====================================================================
// sha3_fcov.sv - coverage of SHA3_v2, bound to the DUT (no RTL / testbench-port change).
//   bind SHA3_v2 sha3_fcov u_fcov (...)   at the bottom of this file.
//
//   cg_word   every accepted input word : function, last-word byte count (0..7)
//   cg_msg    every accepted message    : function x length class x block position x out_lanes
//   cg_pipe   pipeline overlap          : a new message starting while the sponge / output stage is busy
//   cg_state  pipeline state combinations, ready stalls
//   cg_rtl    BRANCH + CONDITION coverage of SHA3_v2.v, one coverpoint per decision
//             (xcrg 2022.1 crashes while writing the code-coverage pages of SHA3_v2.v, so the
//              decisions are measured here, where the working functional report can show them)
//
// Bins that cannot occur are not modelled (reasons next to each):
//   - cp_in_state / ready-vs-state cross : ready == (in_cs == RD) (SHA3_v2.v line 173), so a word can
//     only be accepted in RD and the design can only stall in PAD / FULL
//   - function x output lanes for SHA3-224/256/384/512 : the digest size is fixed, only the digest
//     length is meaningful; it is checked by cp_sha3_digest
//   - length x block position : position = (words-1) mod lanes, so 1 word -> 0, 2..3 words -> 1..2,
//     4..8 words -> 3..7, 9..16 words -> 8..15 (or wrapped to 0)
//   - the three `default:` arms of the next-state cases (in_cs == 3, sp_cs / out_cs are 1 bit)
// =====================================================================
module sha3_fcov (
	input        clk,
	input        rst_n,
	input        is_valid,
	input [63:0] in_data,
	input        in_isLast,
	input [4:0]  num_lanes,
	input [7:0]  pad_bytes,
	input [6:0]  out_lanes,
	input [2:0]  last_word_bytes,
	input        ready,
	input        out_valid,
	input [1:0]  in_cs,       // RD / PAD / FULL
	input        sp_cs,       // LOAD / PERMUTE
	input        out_cs,      // O_NONE / OUTPUT
	// internal decision signals of SHA3_v2
	input        accept_w,    // is_valid && in_cs == RD
	input        pd,          // permutation just finished
	input        sq_more,
	input        sq_fin,
	input        cont,
	input        load_now,
	input        blk_full,
	input        perm_start,
	input        perm_done,
	input        s_last,
	input        b_last,
	input [6:0]  s_rem,
	input [4:0]  s_nl,
	input [4:0]  o_left,
	input [4:0]  icnt
);
	// ---- function decoded from (rate in lanes, pad byte): 0..5 = SHA3-224/256/384/512 SHAKE128/256, 6 = other
	function automatic int func_of(input [4:0] nl, input [7:0] pb);
		if (pb == 8'h06) begin
			if (nl == 5'd18) return 0;
			if (nl == 5'd17) return 1;
			if (nl == 5'd13) return 2;
			if (nl == 5'd9)  return 3;
		end else if (pb == 8'h1F) begin
			if (nl == 5'd21) return 4;
			if (nl == 5'd17) return 5;
		end
		return 6;
	endfunction

	wire accept = rst_n && is_valid && ready;     // a word is taken this cycle

	// ---- per-message tracking
	int unsigned wcnt;
	bit          in_msg;
	bit          gap_in_msg;
	bit          started_busy_sp, started_busy_out;
	int unsigned l_len, l_blocks, l_pos;
	int          l_func;
	bit [6:0]    l_ol;
	bit [2:0]    l_lwb;
	bit          l_gap, l_busy_sp, l_busy_out;
	bit          msg_pulse;

	always @(posedge clk) begin
		msg_pulse <= 1'b0;
		if (!rst_n) begin
			wcnt <= 0; in_msg <= 0; gap_in_msg <= 0; started_busy_sp <= 0; started_busy_out <= 0;
		end else begin
			if (in_msg && !is_valid) gap_in_msg <= 1'b1;
			if (accept) begin
				if (!in_msg) begin
					in_msg <= 1'b1; gap_in_msg <= 1'b0;
					started_busy_sp  <= sp_cs;
					started_busy_out <= out_cs;
				end
				if (in_isLast) begin
					l_len      <= wcnt + 1;
					l_blocks   <= wcnt / num_lanes + 1;
					l_pos      <= wcnt % num_lanes;
					l_func     <= func_of(num_lanes, pad_bytes);
					l_ol       <= out_lanes;
					l_lwb      <= last_word_bytes;
					l_gap      <= gap_in_msg || (in_msg && !is_valid);
					l_busy_sp  <= in_msg ? started_busy_sp  : sp_cs;
					l_busy_out <= in_msg ? started_busy_out : out_cs;
					msg_pulse  <= 1'b1;
					wcnt <= 0; in_msg <= 1'b0;
				end else begin
					wcnt <= wcnt + 1;
				end
			end
		end
	end

	// =================================================================
	covergroup cg_word @(posedge clk iff accept);
		option.per_instance = 1;
		cp_func : coverpoint func_of(num_lanes, pad_bytes) {
			bins sha3_224 = {0}; bins sha3_256 = {1}; bins sha3_384 = {2}; bins sha3_512 = {3};
			bins shake128 = {4}; bins shake256 = {5};
			illegal_bins unknown = {6};
		}
		cp_last : coverpoint in_isLast { bins body = {0}; bins last = {1}; }
		cp_lwb  : coverpoint last_word_bytes iff (in_isLast) {
			bins b0 = {0}; bins b1 = {1}; bins b2 = {2}; bins b3 = {3};
			bins b4 = {4}; bins b5 = {5}; bins b6 = {6}; bins b7 = {7};
		}
		cross_func_lwb : cross cp_func, cp_lwb;
	endgroup

	// =================================================================
	covergroup cg_msg @(posedge clk iff msg_pulse);
		option.per_instance = 1;
		cp_func : coverpoint l_func {
			bins sha3_224 = {0}; bins sha3_256 = {1}; bins sha3_384 = {2}; bins sha3_512 = {3};
			bins shake128 = {4}; bins shake256 = {5};
		}
		cp_func_shake : coverpoint l_func iff (l_func >= 4) { bins shake128 = {4}; bins shake256 = {5}; }
		cp_len : coverpoint l_len {
			bins empty_or_1w = {1}; bins w2_3 = {[2:3]}; bins w4_8 = {[4:8]}; bins w9_16 = {[9:16]};
			bins w17_32 = {[17:32]}; bins w33_128 = {[33:128]}; bins w129_up = {[129:$]};
		}
		cp_blocks : coverpoint l_blocks {
			bins one = {1}; bins two = {2}; bins three_four = {[3:4]}; bins five_up = {[5:$]};
		}
		cp_pos : coverpoint l_pos {
			bins first_lane = {0}; bins middle = {[1:15]}; bins near_end = {[16:19]}; bins last_lane = {[20:20]};
		}
		cp_ol_shake : coverpoint l_ol iff (l_func >= 4) {
			bins one = {1}; bins two_4 = {[2:4]}; bins five_8 = {[5:8]}; bins nine_16 = {[9:16]};
			bins b17_20 = {[17:20]}; bins b21 = {21}; bins b22_42 = {[22:42]}; bins b43_63 = {[43:63]};
			bins b64_126 = {[64:126]}; bins b127_max = {127};
		}
		// SHA3-x: digest size in lanes (func*100 + lanes): 224 -> 4, 256 -> 4, 384 -> 6, 512 -> 8
		cp_sha3_digest : coverpoint (l_func * 100 + int'(l_ol)) iff (l_func < 4) {
			bins d224 = {4}; bins d256 = {104}; bins d384 = {206}; bins d512 = {308};
		}
		cp_gap : coverpoint l_gap { bins back_to_back = {0}; bins idle_inside_msg = {1}; }
		cross_func_len : cross cp_func, cp_len;
		cross_shake_ol : cross cp_func_shake, cp_ol_shake;
		cross_len_pos  : cross cp_len, cp_pos {
			ignore_bins imp_1w   = binsof(cp_len.empty_or_1w) && (binsof(cp_pos.middle) || binsof(cp_pos.near_end) || binsof(cp_pos.last_lane));
			ignore_bins imp_2_3  = binsof(cp_len.w2_3) && (binsof(cp_pos.first_lane) || binsof(cp_pos.near_end) || binsof(cp_pos.last_lane));
			ignore_bins imp_4_8  = binsof(cp_len.w4_8) && (binsof(cp_pos.first_lane) || binsof(cp_pos.near_end) || binsof(cp_pos.last_lane));
			ignore_bins imp_9_16 = binsof(cp_len.w9_16) && (binsof(cp_pos.near_end) || binsof(cp_pos.last_lane));
		}
	endgroup

	// =================================================================
	covergroup cg_pipe @(posedge clk iff msg_pulse);
		option.per_instance = 1;
		cp_busy_sp  : coverpoint l_busy_sp  { bins sponge_idle = {0}; bins overlap_sponge_busy = {1}; }
		cp_busy_out : coverpoint l_busy_out { bins output_idle = {0}; bins overlap_output_busy = {1}; }
		cross_busy  : cross cp_busy_sp, cp_busy_out;
	endgroup

	// =================================================================
	covergroup cg_state @(posedge clk iff rst_n);
		option.per_instance = 1;
		cp_states : coverpoint {in_cs, sp_cs, out_cs} {
			bins rd_load_none      = {4'b00_0_0};
			bins rd_permute_none   = {4'b00_1_0};
			bins rd_load_output    = {4'b00_0_1};
			bins rd_permute_output = {4'b00_1_1};
			bins pad_any           = {4'b01_0_0, 4'b01_0_1, 4'b01_1_0, 4'b01_1_1};
			bins full_any          = {4'b10_0_0, 4'b10_0_1, 4'b10_1_0, 4'b10_1_1};
		}
		cp_ready : coverpoint ready { bins stalled = {0}; bins accepting = {1}; }
		cp_outv  : coverpoint out_valid { bins quiet = {0}; bins streaming = {1}; }
	endgroup

	// =================================================================
	// BRANCH and CONDITION coverage of SHA3_v2.v
	//   branch    : every if / else / case arm, both outcomes
	//   condition : for an AND, "all terms true" and "each single term false, others true";
	//               for an OR, "all terms false" and "each single term true, others false"
	//               (each term is shown to decide the outcome on its own)
	// =================================================================
	wire sp_perm  = (sp_cs == 1'b1);
	wire sp_load  = (sp_cs == 1'b0);
	wire o_out    = (out_cs == 1'b1);
	wire o_nz     = (o_left != 5'd0);
	wire gt       = (s_rem > s_nl);
	wire pd_s_l   = pd && s_last;
	wire nps      = !(pd && s_last);
	wire x_or     = sp_load || cont || sq_fin;
	wire icnt_end = (icnt == num_lanes - 5'd1);

	covergroup cg_rtl @(posedge clk iff rst_n);
		option.per_instance = 1;

		// ---- branches: next-state cases (default arms unreachable, see header) ----
		br_in_cs   : coverpoint in_cs {
			bins rd = {0}; bins pad = {1}; bins full = {2};
			ignore_bins unreachable_default = {3};
		}
		br_in_rd   : coverpoint {accept_w, in_isLast, icnt_end} iff (in_cs == 2'd0) {     // RD arm
			bins no_word        = {3'b0_0_0, 3'b0_0_1, 3'b0_1_0, 3'b0_1_1};
			bins word_last      = {3'b1_1_0, 3'b1_1_1};
			bins word_blockend  = {3'b1_0_1};
			bins word_body      = {3'b1_0_0};
		}
		br_full    : coverpoint load_now iff (in_cs == 2'd2) { bins waits = {0}; bins taken = {1}; }
		br_sp      : coverpoint sp_cs { bins load = {0}; bins permute = {1}; }
		br_sp_load : coverpoint blk_full iff (sp_load) { bins no_block = {0}; bins block = {1}; }
		br_sp_perm : coverpoint {pd, (sq_more || blk_full)} iff (sp_perm) {
			bins running      = {2'b00, 2'b01};
			bins done_loop    = {2'b11};       // next permutation starts right away
			bins done_to_load = {2'b10};
		}
		br_out     : coverpoint out_cs { bins none = {0}; bins streaming = {1}; }
		br_out_ns0 : coverpoint pd_s_l iff (!o_out) { bins stay = {0}; bins start = {1}; }
		br_out_ns1 : coverpoint {nps, o_nz} iff (o_out) {
			bins keep_streaming = {2'b11, 2'b01, 2'b00};   // lanes left, or a new squeeze block was just captured
			bins stop           = {2'b10};                // last lane is on out_data this cycle
		}
		br_out_dp  : coverpoint {o_out, o_nz} { bins stream_lane = {2'b11}; bins idle_lane = {2'b00, 2'b01, 2'b10}; }

		// ---- branches: datapath ----
		br_rd_data : coverpoint {accept_w, in_isLast} iff (in_cs == 2'd0) {
			bins last_word_masked = {2'b11}; bins body_word = {2'b10};
		}
		br_rd_cnt  : coverpoint {in_isLast, icnt_end} iff (accept_w && in_cs == 2'd0) {
			bins block_boundary = {2'b01}; bins last_word = {2'b10, 2'b11}; bins count_up = {2'b00};
		}
		br_load_b  : coverpoint b_last iff (load_now) { bins not_last_block = {0}; bins last_block = {1}; }
		br_perm_st : coverpoint {perm_start, perm_done} iff (sp_perm) {
			bins start_cycle = {2'b10, 2'b11}; bins running = {2'b00}; bins finished = {2'b01};
		}
		br_abs     : coverpoint blk_full iff (sp_perm && !perm_start && perm_done && !s_last) {
			bins absorb_no_next_block = {0}; bins absorb_next_block_waiting = {1};
		}
		br_sq      : coverpoint {gt, blk_full} iff (sp_perm && !perm_start && perm_done && s_last) {
			bins more_blocks       = {2'b10, 2'b11};
			bins finished_clean    = {2'b00};
			bins finished_blk_wait = {2'b01};
		}

		// ---- conditions (AND: all-true + each-term-false; OR: all-false + each-term-true) ----
		cd_pd       : coverpoint {sp_perm, !perm_start, perm_done}   iff (rst_n) { bins t = {3'b111}; bins f_sp = {3'b011}; bins f_start = {3'b101}; bins f_done = {3'b110}; }
		cd_sqmore   : coverpoint {pd, s_last, gt}                    iff (rst_n) { bins t = {3'b111}; bins f_pd = {3'b011}; bins f_last = {3'b101}; bins f_gt = {3'b110}; }
		cd_sqfin    : coverpoint {pd, s_last, !gt}                   iff (rst_n) { bins t = {3'b111}; bins f_pd = {3'b011}; bins f_last = {3'b101}; bins f_gt = {3'b110}; }
		cd_cont     : coverpoint {pd, !s_last}                       iff (rst_n) { bins t = {2'b11};  bins f_pd = {2'b01};  bins f_last = {2'b10}; }
		cd_load_and : coverpoint {blk_full, x_or}                    iff (rst_n) { bins t = {2'b11};  bins f_blk = {2'b01}; bins f_or = {2'b10}; }
		cd_load_or  : coverpoint {sp_load, cont, sq_fin}             iff (blk_full) {
			bins all_f = {3'b000}; bins only_load = {3'b100}; bins only_cont = {3'b010}; bins only_fin = {3'b001};
		}
		cd_spns     : coverpoint {sq_more, blk_full}                 iff (pd) { bins all_f = {2'b00}; bins only_sqmore = {2'b10}; bins only_blk = {2'b01}; }
		cd_out_start: coverpoint {pd, s_last}                        iff (!o_out) { bins t = {2'b11}; bins f_pd = {2'b01}; bins f_last = {2'b10}; }
		// f_nps would need a squeeze block to finish while the previous block's last lane is on the bus.
		// Permute takes 26 cycles (start + 24 rounds + done), the longest stream is 21 cycles, so it cannot
		// happen with this Permute.v (checked at run time by INV2 below).
		cd_out_stop : coverpoint {nps, !o_nz}                        iff (o_out) {
			bins t = {2'b11}; bins f_left = {2'b10};
			ignore_bins f_nps_unreachable = {2'b01};
		}
		// f_out would need o_left != 0 while out_cs != OUTPUT. o_left is loaded on the same edge that
		// enters OUTPUT and OUTPUT is only left once o_left == 0, so o_left != 0 implies OUTPUT (INV1 below).
		cd_out_dp   : coverpoint {o_out, o_nz}                       iff (rst_n) {
			bins t = {2'b11}; bins f_left = {2'b10};
			ignore_bins f_out_unreachable = {2'b01};
		}
		cd_accept   : coverpoint {is_valid, (in_cs == 2'd0)}         iff (rst_n) { bins t = {2'b11}; bins f_valid = {2'b01}; bins f_rd = {2'b10}; }
		cd_rd_end   : coverpoint {in_isLast, icnt_end}               iff (accept_w && in_cs == 2'd0) {
			bins all_f = {2'b00}; bins only_last = {2'b10}; bins only_end = {2'b01};
		}
	endgroup

	// ---- run-time checks of the invariants that justify the two excluded condition bins ----
	int unsigned inv_viol, inv_checks;
	always @(posedge clk) if (rst_n) begin
		inv_checks <= inv_checks + 1;
		if (o_left != 5'd0 && out_cs != 1'b1) begin                     // INV1
			inv_viol <= inv_viol + 1;
			$error("FCOV INV1 violated: o_left != 0 while out_cs != OUTPUT");
		end
		if (out_cs == 1'b1 && pd && s_last) begin                      // INV2
			inv_viol <= inv_viol + 1;
			$error("FCOV INV2 violated: squeeze block finished while the previous block was still streaming");
		end
	end

	cg_word  u_word  = new();
	cg_msg   u_msg   = new();
	cg_pipe  u_pipe  = new();
	cg_state u_state = new();
	cg_rtl   u_rtl   = new();
endmodule

// attach to every SHA3_v2 instance; ports and internal signals come from the DUT scope
bind SHA3_v2 sha3_fcov u_fcov (
	.clk(clk), .rst_n(rst_n), .is_valid(is_valid), .in_data(in_data), .in_isLast(in_isLast),
	.num_lanes(num_lanes), .pad_bytes(pad_bytes), .out_lanes(out_lanes),
	.last_word_bytes(last_word_bytes), .ready(ready), .out_valid(out_valid),
	.in_cs(in_cs), .sp_cs(sp_cs), .out_cs(out_cs),
	.accept_w(accept), .pd(pd), .sq_more(sq_more), .sq_fin(sq_fin), .cont(cont), .load_now(load_now),
	.blk_full(blk_full), .perm_start(perm_start), .perm_done(perm_done), .s_last(s_last), .b_last(b_last),
	.s_rem(s_rem), .s_nl(s_nl), .o_left(o_left), .icnt(icnt)
);
