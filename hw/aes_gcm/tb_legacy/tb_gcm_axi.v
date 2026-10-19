`timescale 1 ns / 1 ps
// ============================================================
// tb_gcm_axi.v  -  Comprehensive AES-256-GCM testbench
//
// Runs 4 sessions back-to-back:
//   S1 TC14   : K=0,  IV=0,  PT=0     (NIST baseline)
//   S2 TC-NZ1 : K?0,  IV=0,  PT=0     (non-trivial key)
//   S3 TC-NZ2 : K?0,  IV?0,  PT?0    (full non-trivial)
//   S4 TC-RT  : K=0,  IV=0,  PT=0     (reload = repeat TC14,
//                                       verifies GHASH reset)
// ============================================================
module tb_gcm_axi;

    // ----------------------------------------------------------------
    // Clock / reset
    // ----------------------------------------------------------------
    reg aclk    = 0;
    reg aresetn = 0;
    always #5 aclk = ~aclk;   // 100 MHz

    // ----------------------------------------------------------------
    // AXI4-Lite master signals
    // ----------------------------------------------------------------
    reg  [6:0]  awaddr=0; reg [2:0] awprot=0; reg awvalid=0; wire awready;
    reg [31:0]  wdata=0;  reg [3:0] wstrb=4'hF; reg wvalid=0; wire wready;
    wire [1:0]  bresp; wire bvalid; reg bready=0;
    reg  [6:0]  araddr=0; reg [2:0] arprot=0; reg arvalid=0; wire arready;
    wire [31:0] rdata; wire [1:0] rresp; wire rvalid; reg rready=0;

    // ----------------------------------------------------------------
    // DUT
    // ----------------------------------------------------------------
    gcm_axi_v1_0_S00_AXI #(.C_S_AXI_DATA_WIDTH(32),.C_S_AXI_ADDR_WIDTH(7)) dut (
        .S_AXI_ACLK(aclk),.S_AXI_ARESETN(aresetn),
        .S_AXI_AWADDR(awaddr),.S_AXI_AWPROT(awprot),.S_AXI_AWVALID(awvalid),.S_AXI_AWREADY(awready),
        .S_AXI_WDATA(wdata),.S_AXI_WSTRB(wstrb),.S_AXI_WVALID(wvalid),.S_AXI_WREADY(wready),
        .S_AXI_BRESP(bresp),.S_AXI_BVALID(bvalid),.S_AXI_BREADY(bready),
        .S_AXI_ARADDR(araddr),.S_AXI_ARPROT(arprot),.S_AXI_ARVALID(arvalid),.S_AXI_ARREADY(arready),
        .S_AXI_RDATA(rdata),.S_AXI_RRESP(rresp),.S_AXI_RVALID(rvalid),.S_AXI_RREADY(rready));

    // ----------------------------------------------------------------
    // Assertions + coverage (Option A - instantiated alongside DUT)
    // ----------------------------------------------------------------
    gcm_assertions u_assert (
        .clk             (aclk),
        .resetn          (aresetn),
        .awvalid         (awvalid),
        .awready         (awready),
        .wvalid          (wvalid),
        .wready          (wready),
        .bvalid          (bvalid),
        .bready          (bready),
        .arvalid         (arvalid),
        .arready         (arready),
        .rvalid          (rvalid),
        .rready          (rready),
        .gcm_state       (dut.gcm_state),
        .gcm_ctrl_reg    (dut.gcm_inst.core.gcm_ctrl_reg),
        .aes_valid       (dut.gcm_inst.core.aes_valid),
        .tag_ready       (dut.gcm_inst.core.tag_ready_reg),
        .ciphertext_latch(dut.ciphertext_latch),
        .tag_latch       (dut.tag_latch)
    );

    // ----------------------------------------------------------------
    // Register map
    // ----------------------------------------------------------------
    localparam KEY0=7'h00,KEY1=7'h04,KEY2=7'h08,KEY3=7'h0C,
               KEY4=7'h10,KEY5=7'h14,KEY6=7'h18,KEY7=7'h1C;
    localparam B0=7'h20,B1=7'h24,B2=7'h28,B3=7'h2C;
    localparam N0=7'h30,N1=7'h34,N2=7'h38,N3=7'h3C;
    localparam CTRL=7'h40, STATUS=7'h44;
    localparam T0=7'h48,T1=7'h4C,T2=7'h50,T3=7'h54;
    localparam CTRL_INIT=32'h1, CTRL_NEXT=32'h2, CTRL_DONE=32'h4;

    // ----------------------------------------------------------------
    // AXI tasks
    // ----------------------------------------------------------------
    task axi_write; input [6:0] addr; input [31:0] data;
    begin
        @(negedge aclk); awaddr=addr; awvalid=1; wdata=data; wstrb=4'hF; wvalid=1; bready=1;
        @(posedge aclk); while(!(awready&&wready)) @(posedge aclk);
        @(negedge aclk); awvalid=0; wvalid=0;
        @(posedge aclk); while(!bvalid) @(posedge aclk);
        @(negedge aclk); bready=0;
    end endtask

    task axi_read; input [6:0] addr; output [31:0] data;
    begin
        @(negedge aclk); araddr=addr; arvalid=1; rready=1;
        @(posedge aclk); while(!arready) @(posedge aclk);
        @(negedge aclk); arvalid=0;
        @(posedge aclk); while(!rvalid) @(posedge aclk);
        data=rdata; @(negedge aclk); rready=0;
    end endtask

    // ----------------------------------------------------------------
    // One full encrypt session
    // ----------------------------------------------------------------
    task run_session;
        input [255:0] key;
        input [95:0]  iv;
        input [127:0] pt;
        input [127:0] exp_ct;
        input [127:0] exp_tag;
        input [63:0]  label;   // unused, just for display
        output        ct_ok;
        output        tag_ok;
        reg [31:0]    b0,b1,b2,b3,t0,t1,t2,t3;
    begin
        axi_write(KEY0,key[255:224]); axi_write(KEY1,key[223:192]);
        axi_write(KEY2,key[191:160]); axi_write(KEY3,key[159:128]);
        axi_write(KEY4,key[127:96]);  axi_write(KEY5,key[95:64]);
        axi_write(KEY6,key[63:32]);   axi_write(KEY7,key[31:0]);
        axi_write(N0,iv[95:64]); axi_write(N1,iv[63:32]);
        axi_write(N2,iv[31:0]);  axi_write(N3,32'h00000001);
        axi_write(B0,pt[127:96]); axi_write(B1,pt[95:64]);
        axi_write(B2,pt[63:32]);  axi_write(B3,pt[31:0]);
        axi_write(CTRL,CTRL_INIT); axi_write(CTRL,32'h0);
        repeat(300) @(posedge aclk);
        axi_write(CTRL,CTRL_NEXT); axi_write(CTRL,32'h0);
        repeat(300) @(posedge aclk);
        axi_write(CTRL,CTRL_DONE); axi_write(CTRL,32'h0);
        repeat(600) @(posedge aclk);   // extra margin for GHASH length block
        axi_read(B0,b0); axi_read(B1,b1); axi_read(B2,b2); axi_read(B3,b3);
        axi_read(T0,t0); axi_read(T1,t1); axi_read(T2,t2); axi_read(T3,t3);
        ct_ok  = ({b0,b1,b2,b3} == exp_ct);
        tag_ok = ({t0,t1,t2,t3} == exp_tag);
        $display("CT  got:  %08X_%08X_%08X_%08X", b0,b1,b2,b3);
        $display("CT  exp:  %08X_%08X_%08X_%08X",
            exp_ct[127:96],exp_ct[95:64],exp_ct[63:32],exp_ct[31:0]);
        $display("TAG got:  %08X_%08X_%08X_%08X", t0,t1,t2,t3);
        $display("TAG exp:  %08X_%08X_%08X_%08X",
            exp_tag[127:96],exp_tag[95:64],exp_tag[63:32],exp_tag[31:0]);
        $display("CT  %s | TAG %s", ct_ok?"PASS":"FAIL", tag_ok?"PASS":"FAIL");
    end endtask

    // ----------------------------------------------------------------
    // Test vectors (from golden_ref.py)
    // ----------------------------------------------------------------
    // TC14 - K=0, IV=0, PT=0
    localparam [255:0] K_TC14  = 256'h0;
    localparam [95:0]  IV_TC14 = 96'h0;
    localparam [127:0] PT_TC14 = 128'h0;
    localparam [127:0] CT_TC14  = 128'hcea7403d4d606b6e074ec5d3baf39d18;
    localparam [127:0] TAG_TC14 = 128'hd0d1c8a799996bf0265b98b5d48ab919;

    // TC-NZ1 - K=0x000102..1f, IV=0, PT=0
    localparam [255:0] K_NZ1  = 256'h000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;
    localparam [95:0]  IV_NZ1 = 96'h0;
    localparam [127:0] PT_NZ1 = 128'h0;
    localparam [127:0] CT_NZ1  = 128'h0ebcb5deb52c83bd08a8a935182c9199;
    localparam [127:0] TAG_NZ1 = 128'h3862642986c953e87b3ce99b0decdf34;

    // TC-NZ2 - K=0x000102..1f, IV=0x000102..0b, PT=0x000102..0f
    localparam [255:0] K_NZ2  = 256'h000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;
    localparam [95:0]  IV_NZ2 = 96'h000102030405060708090a0b;
    localparam [127:0] PT_NZ2 = 128'h000102030405060708090a0b0c0d0e0f;
    localparam [127:0] CT_NZ2  = 128'h4703d418c1e0c41c85489d80bde47662;
    localparam [127:0] TAG_NZ2 = 128'hed395508276ff660850d12d3e755eba5;

    // ----------------------------------------------------------------
    // Scoreboard
    // ----------------------------------------------------------------
    integer pass_ct=0, fail_ct=0, pass_tag=0, fail_tag=0;
    reg ct_ok, tag_ok;

    // ----------------------------------------------------------------
    // Main sequence
    // ----------------------------------------------------------------
    initial begin
        $dumpfile("tb_gcm_axi.vcd");
        $dumpvars(0, tb_gcm_axi);
        aresetn=0; repeat(20) @(posedge aclk);
        aresetn=1; repeat(5)  @(posedge aclk);

        // --- S1: TC14 ---
        $display("\n=== S1: TC14  K=0 IV=0 PT=0 ===");
        run_session(K_TC14,IV_TC14,PT_TC14,CT_TC14,TAG_TC14,64'h0,ct_ok,tag_ok);
        if(ct_ok)  pass_ct = pass_ct + 1; else fail_ct = fail_ct + 1;
        if(tag_ok) pass_tag = pass_tag + 1; else fail_tag = fail_tag + 1;

        // --- S2: TC-NZ1 ---
        $display("\n=== S2: TC-NZ1  K!=0 IV=0 PT=0 ===");
        run_session(K_NZ1,IV_NZ1,PT_NZ1,CT_NZ1,TAG_NZ1,64'h0,ct_ok,tag_ok);
        if(ct_ok)  pass_ct = pass_ct + 1; else fail_ct = fail_ct + 1;
        if(tag_ok) pass_tag = pass_tag + 1; else fail_tag = fail_tag + 1;

        // --- S3: TC-NZ2 ---
        $display("\n=== S3: TC-NZ2  K!=0 IV!=0 PT!=0 ===");
        run_session(K_NZ2,IV_NZ2,PT_NZ2,CT_NZ2,TAG_NZ2,64'h0,ct_ok,tag_ok);
        if(ct_ok)  pass_ct = pass_ct + 1; else fail_ct = fail_ct + 1;
        if(tag_ok) pass_tag = pass_tag + 1; else fail_tag = fail_tag + 1;

        // --- S4: TC-RT (repeat TC14 - verifies GHASH reset) ---
        $display("\n=== S4: TC-RT  K=0 IV=0 PT=0 (GHASH reset check) ===");
        run_session(K_TC14,IV_TC14,PT_TC14,CT_TC14,TAG_TC14,64'h0,ct_ok,tag_ok);
        if(ct_ok)  pass_ct = pass_ct + 1; else fail_ct = fail_ct + 1;
        if(tag_ok) pass_tag = pass_tag + 1; else fail_tag = fail_tag + 1;

        // -------------------------------------------------------
        // Person B GHASH reset verification:
        // 3 consecutive identical TC14 operations, no reset between.
        // All three must produce identical correct output.
        // If Op1 passes but Op2/3 fail ? GHASH accumulator not clearing.
        // -------------------------------------------------------
        $display("\n=== GHASH RESET VERIFICATION - 3x identical TC14 ===");
        begin : ghash_check
            reg ct1_ok, tag1_ok;
            reg ct2_ok, tag2_ok;
            reg ct3_ok, tag3_ok;

            $display("-- Op1 --");
            run_session(K_TC14,IV_TC14,PT_TC14,CT_TC14,TAG_TC14,64'h0,ct1_ok,tag1_ok);

            $display("-- Op2 --");
            run_session(K_TC14,IV_TC14,PT_TC14,CT_TC14,TAG_TC14,64'h0,ct2_ok,tag2_ok);

            $display("-- Op3 --");
            run_session(K_TC14,IV_TC14,PT_TC14,CT_TC14,TAG_TC14,64'h0,ct3_ok,tag3_ok);

            $display("\n-- GHASH Reset Result --");
            if (ct1_ok && ct2_ok && ct3_ok && tag1_ok && tag2_ok && tag3_ok)
                $display("GHASH RESET PASS - all 3 identical, safe to generate bitstream");
            else begin
                if (!ct1_ok || !tag1_ok)
                    $display("GHASH RESET FAIL - Op1 wrong, not a GHASH reset bug (deeper issue)");
                else
                    $display("GHASH RESET FAIL - Op1 ok but Op2/3 differ, accumulator not clearing");
            end
        end

        // --- Summary ---
        $display("\n========== SUMMARY ==========");
        $display("CT  : %0d/4 PASS", pass_ct);
        $display("TAG : %0d/4 PASS", pass_tag);
        if(pass_ct==4 && pass_tag==4)
            $display("ALL PASS");
        else
            $display("FAILURES PRESENT");
        $display("==============================");
        $finish;
    end

    initial begin #80_000_000; $display("GLOBAL TIMEOUT"); $finish; end

endmodule