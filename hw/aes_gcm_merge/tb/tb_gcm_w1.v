// tb_gcm_w1.v - self-checking W1 testbench for gcm_axi_v1_0_S00_AXI
//   ID / VERSION read-back and read-only, CTRL[5] soft reset (mid register job,
//   mid stream job with the DMA stalled on both sides, SRST together with a
//   command bit), BVALID returned for the reset write, known-answer vectors
//   (register mode and stream mode) before and after every soft reset.
// Expected values: AES-256-GCM from pycryptodome, see gen_kat.py.
// Compile: aes_sbox.v aes_key_mem.v aes_pipe.v gcm_gmul.v gcm_core.v gcm.v
//          gcm_axi_v1_0_S00_AXI.v tb_gcm_w1.v   (top: tb_gcm_w1)
`timescale 1ns/1ps
module tb_gcm_w1;
reg clk = 1'b0, aresetn = 1'b0;
always #5 clk = ~clk;

// register offsets
localparam A_KEY0 = 7'h00, A_BLOCK0 = 7'h20, A_NONCE0 = 7'h30, A_CTRL = 7'h40, A_STATUS = 7'h44,
           A_TAG0 = 7'h48, A_TAGIN0 = 7'h58, A_BLKCFG = 7'h68, A_AADLEN = 7'h6C, A_MSGLEN = 7'h70,
           A_ID = 7'h78, A_VERSION = 7'h7C;
localparam C_INIT = 32'h01, C_NEXT = 32'h02, C_DONE = 32'h04, C_STREAM = 32'h10, C_SRST = 32'h20;
localparam [31:0] ID_EXP = 32'h4147_434D, VERSION_EXP = 32'h0001_0001;

reg  [6:0]   awaddr = 0;  reg awvalid = 0;  wire awready;
reg  [31:0]  wdata = 0;   reg [3:0] wstrb = 4'hF;  reg wvalid = 0;  wire wready;
wire [1:0]   bresp;       wire bvalid;      reg bready = 0;
reg  [6:0]   araddr = 0;  reg arvalid = 0;  wire arready;
wire [31:0]  rdata;       wire [1:0] rresp; wire rvalid;  reg rready = 0;
reg  [127:0] s_tdata = 0; reg s_tvalid = 0; reg s_tlast = 0; wire s_tready;
wire [127:0] m_tdata;     wire [15:0] m_tkeep; wire m_tvalid; wire m_tlast; reg m_tready = 1;

gcm_axi_v1_0_S00_AXI dut(
	.S_AXI_ACLK(clk), .S_AXI_ARESETN(aresetn),
	.S_AXI_AWADDR(awaddr), .S_AXI_AWPROT(3'd0), .S_AXI_AWVALID(awvalid), .S_AXI_AWREADY(awready),
	.S_AXI_WDATA(wdata), .S_AXI_WSTRB(wstrb), .S_AXI_WVALID(wvalid), .S_AXI_WREADY(wready),
	.S_AXI_BRESP(bresp), .S_AXI_BVALID(bvalid), .S_AXI_BREADY(bready),
	.S_AXI_ARADDR(araddr), .S_AXI_ARPROT(3'd0), .S_AXI_ARVALID(arvalid), .S_AXI_ARREADY(arready),
	.S_AXI_RDATA(rdata), .S_AXI_RRESP(rresp), .S_AXI_RVALID(rvalid), .S_AXI_RREADY(rready),
	.s_axis_tdata(s_tdata), .s_axis_tvalid(s_tvalid), .s_axis_tready(s_tready), .s_axis_tlast(s_tlast),
	.m_axis_tdata(m_tdata), .m_axis_tkeep(m_tkeep), .m_axis_tvalid(m_tvalid), .m_axis_tready(m_tready),
	.m_axis_tlast(m_tlast)
);

// ---- known-answer data (gen_kat.py)
reg [31:0]  key   [0:7];
reg [31:0]  nonce [0:3];
reg [31:0]  pt1 [0:3], ct1 [0:3], tag1 [0:3];
reg [127:0] s_in  [0:4];   // 2 AAD beats (20 B) + 3 message beats (37 B)
reg [127:0] s_exp [0:3];   // 3 result beats + tag beat
initial begin
	key[0] = 32'h00010203; key[1] = 32'h04050607; key[2] = 32'h08090a0b; key[3] = 32'h0c0d0e0f;
	key[4] = 32'h10111213; key[5] = 32'h14151617; key[6] = 32'h18191a1b; key[7] = 32'h1c1d1e1f;
	nonce[0] = 32'hcafebabe; nonce[1] = 32'hfacedbad; nonce[2] = 32'hdecaf888; nonce[3] = 32'h00000001;
	pt1[0]  = 32'h40414243; pt1[1]  = 32'h44454647; pt1[2]  = 32'h48494a4b; pt1[3]  = 32'h4c4d4e4f;
	ct1[0]  = 32'hcae2e265; ct1[1]  = 32'hee3f095c; ct1[2]  = 32'h0e421796; ct1[3]  = 32'h3750c770;
	tag1[0] = 32'h4748b2ba; tag1[1] = 32'h763a6a56; tag1[2] = 32'hf2436262; tag1[3] = 32'hb0f6c747;
	s_in[0] = 128'hefbeaddecefaedfeefbeaddecefaedfe;
	s_in[1] = 128'h000000000000000000000000d2daadab;
	s_in[2] = 128'h6c655e575049423b342d261f18110a03;
	s_in[3] = 128'hdcd5cec7c0b9b2aba49d968f88817a73;
	s_in[4] = 128'h0000000000000000000000fff8f1eae3;
	s_exp[0] = 128'h53ec432c8d14497d2f625cb53eb1a989;
	s_exp[1] = 128'h23b04779b1bd6de5d0f78f50d9415a7e;
	s_exp[2] = 128'h00000000000000000000003ebe30ba4e;
	s_exp[3] = 128'h734571344962fc505003e57b8aaffe9f;
end

integer errors = 0, i, guard, polls;
reg [31:0] rd;

// ---- output stream collector
reg [127:0] rx [0:15];
integer rx_cnt = 0, rx_last_at = -1;
always @(posedge clk)
	if (m_tvalid && m_tready) begin
		if (rx_cnt < 16) rx[rx_cnt] = m_tdata;
		if (m_tlast) rx_last_at = rx_cnt;
		rx_cnt = rx_cnt + 1;
	end

// ---- AXI4-Lite (fails by timeout if a handshake or BVALID never comes)
task axil_write;
	input [6:0] a; input [31:0] d;
	begin
		@(negedge clk); awaddr = a; wdata = d; wstrb = 4'hF; awvalid = 1; wvalid = 1; bready = 1;
		guard = 0;
		@(posedge clk); while (!(awready && wready) && guard < 100) begin @(posedge clk); guard = guard + 1; end
		@(negedge clk); awvalid = 0; wvalid = 0;
		guard = 0;
		@(posedge clk); while (!bvalid && guard < 100) begin @(posedge clk); guard = guard + 1; end
		if (!bvalid) begin errors = errors + 1; $display("  FAIL: no BVALID for write %h -> %h", d, a); end
		else if (bresp !== 2'b00) begin errors = errors + 1; $display("  FAIL: BRESP %b for write to %h", bresp, a); end
		@(negedge clk); bready = 0;
	end
endtask

task axil_read;
	input [6:0] a; output [31:0] d;
	begin
		@(negedge clk); araddr = a; arvalid = 1; rready = 1;
		guard = 0;
		@(posedge clk); while (!arready && guard < 100) begin @(posedge clk); guard = guard + 1; end
		@(negedge clk); arvalid = 0;
		guard = 0;
		@(posedge clk); while (!rvalid && guard < 100) begin @(posedge clk); guard = guard + 1; end
		if (!rvalid) begin errors = errors + 1; $display("  FAIL: no RVALID for read of %h", a); end
		d = rdata;
		@(negedge clk); rready = 0;
	end
endtask

task expect;
	input [6:0] a; input [31:0] exp; input [8*40-1:0] name;
	begin
		axil_read(a, rd);
		if (rd !== exp) begin errors = errors + 1; $display("  FAIL: %0s = %h, expected %h", name, rd, exp); end
	end
endtask

task cmd;   // rising edge on a CTRL bit, then back to 0 (as the HAL does)
	input [31:0] c;
	begin axil_write(A_CTRL, c); axil_write(A_CTRL, 32'h0); end
endtask

task wait_ready;
	begin
		polls = 0;
		axil_read(A_STATUS, rd);
		while (!rd[0] && polls < 2000) begin axil_read(A_STATUS, rd); polls = polls + 1; end
		if (!rd[0]) begin errors = errors + 1; $display("  FAIL: core never ready, STATUS %h", rd); end
	end
endtask

task soft_reset;   // CTRL[5], STATUS.BUSY while it runs, then idle with CTRL = 0
	begin
		axil_write(A_CTRL, C_SRST);
		axil_read(A_STATUS, rd);
		if (!rd[4] || rd[0]) begin errors = errors + 1; $display("  FAIL: STATUS %h during soft reset, expected BUSY", rd); end
		wait_ready;
		expect(A_STATUS, 32'h0000_0001, "STATUS after soft reset");
		expect(A_CTRL,   32'h0000_0000, "CTRL after soft reset");
	end
endtask

task load_session;   // key, nonce, TAG_IN = 0, INIT (encrypt)
	begin
		for (i = 0; i < 8; i = i + 1) axil_write(A_KEY0 + 4*i, key[i]);
		for (i = 0; i < 4; i = i + 1) axil_write(A_NONCE0 + 4*i, nonce[i]);
		for (i = 0; i < 4; i = i + 1) axil_write(A_TAGIN0 + 4*i, 32'h0);
		cmd(C_INIT);
		wait_ready;
	end
endtask

task kat_register;   // one 16-byte block, no AAD
	begin
		load_session;
		for (i = 0; i < 4; i = i + 1) axil_write(A_BLOCK0 + 4*i, pt1[i]);
		axil_write(A_BLKCFG, 32'h0);
		cmd(C_NEXT);
		wait_ready;
		for (i = 0; i < 4; i = i + 1) expect(A_BLOCK0 + 4*i, ct1[i], "register-mode BLOCK");
		cmd(C_DONE);
		wait_ready;
		for (i = 0; i < 4; i = i + 1) expect(A_TAG0 + 4*i, tag1[i], "register-mode TAG");
		axil_read(A_STATUS, rd);
		if (rd[5]) begin errors = errors + 1; $display("  FAIL: ERR set after register-mode KAT, STATUS %h", rd); end
	end
endtask

task send_beats;   // s_in[from .. to-1]
	input integer from; input integer to;
	integer b;
	begin
		for (b = from; b < to; b = b + 1) begin
			@(negedge clk); s_tdata = s_in[b]; s_tvalid = 1; s_tlast = (b == 4);
			guard = 0;
			@(posedge clk); while (!s_tready && guard < 1000) begin @(posedge clk); guard = guard + 1; end
			if (!s_tready) begin errors = errors + 1; $display("  FAIL: s_axis stalled on beat %0d", b); end
		end
		@(negedge clk); s_tvalid = 0; s_tlast = 0;
	end
endtask

task start_stream;
	begin
		load_session;
		axil_write(A_AADLEN, 32'd20);
		axil_write(A_MSGLEN, 32'd37);
		rx_cnt = 0; rx_last_at = -1;
		cmd(C_STREAM);
	end
endtask

task kat_stream;
	begin
		start_stream;
		send_beats(0, 5);
		guard = 0;
		while (rx_cnt < 4 && guard < 2000) begin @(posedge clk); guard = guard + 1; end
		repeat (20) @(posedge clk);
		if (rx_cnt != 4) begin errors = errors + 1; $display("  FAIL: stream gave %0d beats, expected 4", rx_cnt); end
		else begin
			for (i = 0; i < 4; i = i + 1)
				if (rx[i] !== s_exp[i]) begin errors = errors + 1; $display("  FAIL: stream beat %0d = %h, expected %h", i, rx[i], s_exp[i]); end
			if (rx_last_at != 3) begin errors = errors + 1; $display("  FAIL: TLAST on beat %0d, expected 3", rx_last_at); end
		end
		wait_ready;
	end
endtask

initial begin
	repeat (8) @(negedge clk);
	aresetn = 1'b1;
	repeat (4) @(negedge clk);

	$display("W1: ID / VERSION");
	expect(A_ID,      ID_EXP,      "ID");
	expect(A_VERSION, VERSION_EXP, "VERSION");
	expect(A_CTRL,    32'h0,       "CTRL at reset");
	axil_write(A_ID,      32'hFFFF_FFFF);
	axil_write(A_VERSION, 32'h0);
	expect(A_ID,      ID_EXP,      "ID after write");
	expect(A_VERSION, VERSION_EXP, "VERSION after write");
	expect(A_KEY0,    32'h0,       "KEY0 not hit by ID write");

	$display("W1: known-answer vectors before any soft reset");
	kat_register;
	kat_stream;

	$display("W1: soft reset when idle, registers kept");
	soft_reset;
	expect(A_KEY0,   key[0],   "KEY0 kept over soft reset");
	expect(A_NONCE0, nonce[0], "NONCE0 kept over soft reset");
	expect(A_MSGLEN, 32'd37,   "MSG_LEN kept over soft reset");
	expect(A_TAG0,   32'h0,    "TAG0 cleared by soft reset");

	$display("W1: soft reset in the middle of a register-mode job");
	load_session;
	for (i = 0; i < 4; i = i + 1) axil_write(A_BLOCK0 + 4*i, pt1[i]);
	axil_write(A_BLKCFG, 32'h0);
	axil_write(A_CTRL, C_NEXT);         // NEXT, left set: the stale level must not fire after reset
	soft_reset;
	cmd(C_NEXT);                        // session is gone: NEXT must give ERR, not a result
	wait_ready;
	axil_read(A_STATUS, rd);
	if (!rd[5] || rd[1]) begin errors = errors + 1; $display("  FAIL: STATUS %h after NEXT with no session, expected ERR", rd); end
	kat_register;

	$display("W1: SRST together with INIT in one write: INIT dropped");
	axil_write(A_CTRL, C_SRST | C_INIT);
	wait_ready;
	expect(A_CTRL, 32'h0, "CTRL after SRST|INIT");
	cmd(C_DONE);
	wait_ready;
	axil_read(A_STATUS, rd);
	if (!rd[5]) begin errors = errors + 1; $display("  FAIL: STATUS %h, INIT in the SRST write was not dropped", rd); end

	$display("W1: soft reset mid-stream, input DMA stalled");
	start_stream;
	send_beats(0, 3);                   // AAD and first message beat, then the DMA stalls
	repeat (40) @(posedge clk);
	soft_reset;
	if (s_tready) begin errors = errors + 1; $display("  FAIL: s_axis_tready high after soft reset"); end
	repeat (40) @(posedge clk);
	if (rx_cnt > 1) begin errors = errors + 1; $display("  FAIL: %0d beats came out of an aborted stream", rx_cnt); end
	kat_stream;

	$display("W1: soft reset mid-stream, output DMA stalled (tag pending)");
	m_tready = 0;
	start_stream;
	send_beats(0, 5);
	repeat (100) @(posedge clk);
	if (!m_tvalid) begin errors = errors + 1; $display("  FAIL: no output waiting before reset"); end
	soft_reset;
	if (m_tvalid) begin errors = errors + 1; $display("  FAIL: m_axis_tvalid still high after soft reset"); end
	m_tready = 1;
	repeat (40) @(posedge clk);
	if (rx_cnt != 0) begin errors = errors + 1; $display("  FAIL: %0d stale beats came out after soft reset", rx_cnt); end

	$display("W1: soft reset with a read issued in the same cycle as the reset write");
	fork
		axil_write(A_CTRL, C_SRST);
		begin @(negedge clk); araddr = A_ID; arvalid = 1; rready = 1;
		      @(posedge clk); while (!arready) @(posedge clk);
		      @(negedge clk); arvalid = 0;
		      @(posedge clk); while (!rvalid) @(posedge clk);
		      if (rdata !== ID_EXP) begin errors = errors + 1; $display("  FAIL: ID read during reset = %h", rdata); end
		      @(negedge clk); rready = 0; end
	join
	wait_ready;

	$display("W1: known-answer vectors after all soft resets");
	kat_register;
	kat_stream;

	if (errors == 0) $display("RESULT: PASS");
	else             $display("RESULT: FAIL, %0d errors", errors);
	$finish;
end

initial begin
	#5000000;
	$display("RESULT: FAIL - timeout");
	$finish;
end
endmodule
