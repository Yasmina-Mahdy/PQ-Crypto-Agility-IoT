`timescale 1 ns / 1 ps
// ============================================================================
// axi_mem_model.v - behavioural AXI4 memory for the two AXI DMA master ports
// (MM2S read-only, S2MM write-only). 128-bit data, INCR bursts.
// Memory: 2^AW bytes, addressed by the low AW address bits (the DMA can use
// 64-bit addresses; the high bits select nothing). Random ready/valid gaps
// via STALL_PCT. Checks: INCR burst, full 128-bit size, WLAST position.
// ============================================================================
module axi_mem_model #(parameter AW = 16, parameter STALL_PCT = 0, parameter SEED = 1) (
    input  wire         clk,
    input  wire         resetn,
    // read channel (MM2S)
    input  wire [63:0]  araddr,
    input  wire [7:0]   arlen,
    input  wire [2:0]   arsize,
    input  wire [1:0]   arburst,
    input  wire         arvalid,
    output reg          arready,
    output reg  [127:0] rdata,
    output wire [1:0]   rresp,
    output reg          rlast,
    output reg          rvalid,
    input  wire         rready,
    // write channel (S2MM)
    input  wire [63:0]  awaddr,
    input  wire [7:0]   awlen,
    input  wire [2:0]   awsize,
    input  wire [1:0]   awburst,
    input  wire         awvalid,
    output reg          awready,
    input  wire [127:0] wdata,
    input  wire [15:0]  wstrb,
    input  wire         wlast,
    input  wire         wvalid,
    output reg          wready,
    output wire [1:0]   bresp,
    output reg          bvalid,
    input  wire         bready
);
    reg [7:0] mem [0:(1<<AW)-1];
    assign rresp = 2'b00;
    assign bresp = 2'b00;
    integer seed, errors, i;
    initial begin seed = SEED; errors = 0; end

    function stall; input dummy; begin
        stall = (STALL_PCT > 0) && ((($random(seed) & 32'h7fffffff) % 100) < STALL_PCT);
    end endfunction

    // ---------------- read
    reg        rd_busy;
    reg [AW-1:0] rd_addr;
    reg [7:0]  rd_left;
    always @(posedge clk) begin
        if (!resetn) begin
            arready <= 0; rvalid <= 0; rlast <= 0; rd_busy <= 0; rdata <= 0;
        end else begin
            arready <= !rd_busy && !stall(0);
            if (arvalid && arready && !rd_busy) begin
                if (arburst != 2'b01 || arsize != 3'd4) begin
                    errors = errors + 1;
                    $display("MEM ERROR: AR burst=%0d size=%0d (expect INCR, 16 B)", arburst, arsize);
                end
                rd_busy <= 1; rd_addr <= araddr[AW-1:0]; rd_left <= arlen; arready <= 0;
            end
            if (rd_busy && (!rvalid || rready)) begin
                if (rvalid && rready && rlast) begin
                    rvalid <= 0; rlast <= 0; rd_busy <= 0;
                end else if (!stall(0)) begin
                    for (i = 0; i < 16; i = i + 1) rdata[8*i +: 8] <= mem[rd_addr + i];
                    rvalid  <= 1;
                    rlast   <= (rd_left == 0);
                    rd_addr <= rd_addr + 16;
                    rd_left <= rd_left - 1;
                end else
                    rvalid <= 0;
            end
        end
    end

    // ---------------- write
    reg        wr_busy;
    reg [AW-1:0] wr_addr;
    reg [7:0]  wr_left;
    always @(posedge clk) begin
        if (!resetn) begin
            awready <= 0; wready <= 0; bvalid <= 0; wr_busy <= 0;
        end else begin
            awready <= !wr_busy && !bvalid && !stall(0);
            if (awvalid && awready && !wr_busy) begin
                if (awburst != 2'b01 || awsize != 3'd4) begin
                    errors = errors + 1;
                    $display("MEM ERROR: AW burst=%0d size=%0d (expect INCR, 16 B)", awburst, awsize);
                end
                wr_busy <= 1; wr_addr <= awaddr[AW-1:0]; wr_left <= awlen; awready <= 0;
            end
            wready <= wr_busy && !stall(0);
            if (wr_busy && wvalid && wready) begin
                for (i = 0; i < 16; i = i + 1) if (wstrb[i]) mem[wr_addr + i] <= wdata[8*i +: 8];
                if (wlast != (wr_left == 0)) begin
                    errors = errors + 1;
                    $display("MEM ERROR: WLAST=%0d with %0d beats left", wlast, wr_left);
                end
                wr_addr <= wr_addr + 16;
                wr_left <= wr_left - 1;
                if (wlast) begin wr_busy <= 0; wready <= 0; bvalid <= 1; end
            end
            if (bvalid && bready) bvalid <= 0;
        end
    end
endmodule
