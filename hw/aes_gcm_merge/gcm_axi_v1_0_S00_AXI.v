`timescale 1 ns / 1 ps

	module gcm_axi_v1_0_S00_AXI #
	(
		// Users to add parameters here

		// User parameters ends
		// Do not modify the parameters beyond this line

		// Width of S_AXI data bus
		parameter integer C_S_AXI_DATA_WIDTH	= 32,
		// Width of S_AXI address bus
		parameter integer C_S_AXI_ADDR_WIDTH	= 7
	)
	(
		// Users to add ports here
		// AXI4-Stream data path for stream mode (CTRL[4]); clocked by S_AXI_ACLK.
		// Byte lane i (tdata[8i+7:8i]) carries byte i of the buffer in memory,
		// as an AXI DMA MM2S/S2MM channel produces/consumes it.
		// In : AAD (padded to 16 B) then message (padded to 16 B).
		// Out: message output blocks (last one zero-padded), then one tag beat
		//      with tlast. tkeep is always all ones.
		input  wire [127:0] s_axis_tdata,
		input  wire         s_axis_tvalid,
		output wire         s_axis_tready,
		input  wire         s_axis_tlast,
		output wire [127:0] m_axis_tdata,
		output wire [15:0]  m_axis_tkeep,
		output wire         m_axis_tvalid,
		input  wire         m_axis_tready,
		output wire         m_axis_tlast,
		// User ports ends
		// Do not modify the ports beyond this line

		// Global Clock Signal
		input wire  S_AXI_ACLK,
		// Global Reset Signal. This Signal is Active LOW
		input wire  S_AXI_ARESETN,
		// Write address (issued by master, acceped by Slave)
		input wire [C_S_AXI_ADDR_WIDTH-1 : 0] S_AXI_AWADDR,
		// Write channel Protection type. This signal indicates the
    		// privilege and security level of the transaction, and whether
    		// the transaction is a data access or an instruction access.
		input wire [2 : 0] S_AXI_AWPROT,
		// Write address valid. This signal indicates that the master signaling
    		// valid write address and control information.
		input wire  S_AXI_AWVALID,
		// Write address ready. This signal indicates that the slave is ready
    		// to accept an address and associated control signals.
		output wire  S_AXI_AWREADY,
		// Write data (issued by master, acceped by Slave) 
		input wire [C_S_AXI_DATA_WIDTH-1 : 0] S_AXI_WDATA,
		// Write strobes. This signal indicates which byte lanes hold
    		// valid data. There is one write strobe bit for each eight
    		// bits of the write data bus.    
		input wire [(C_S_AXI_DATA_WIDTH/8)-1 : 0] S_AXI_WSTRB,
		// Write valid. This signal indicates that valid write
    		// data and strobes are available.
		input wire  S_AXI_WVALID,
		// Write ready. This signal indicates that the slave
    		// can accept the write data.
		output wire  S_AXI_WREADY,
		// Write response. This signal indicates the status
    		// of the write transaction.
		output wire [1 : 0] S_AXI_BRESP,
		// Write response valid. This signal indicates that the channel
    		// is signaling a valid write response.
		output wire  S_AXI_BVALID,
		// Response ready. This signal indicates that the master
    		// can accept a write response.
		input wire  S_AXI_BREADY,
		// Read address (issued by master, acceped by Slave)
		input wire [C_S_AXI_ADDR_WIDTH-1 : 0] S_AXI_ARADDR,
		// Protection type. This signal indicates the privilege
    		// and security level of the transaction, and whether the
    		// transaction is a data access or an instruction access.
		input wire [2 : 0] S_AXI_ARPROT,
		// Read address valid. This signal indicates that the channel
    		// is signaling valid read address and control information.
		input wire  S_AXI_ARVALID,
		// Read address ready. This signal indicates that the slave is
    		// ready to accept an address and associated control signals.
		output wire  S_AXI_ARREADY,
		// Read data (issued by slave)
		output wire [C_S_AXI_DATA_WIDTH-1 : 0] S_AXI_RDATA,
		// Read response. This signal indicates the status of the
    		// read transfer.
		output wire [1 : 0] S_AXI_RRESP,
		// Read valid. This signal indicates that the channel is
    		// signaling the required read data.
		output wire  S_AXI_RVALID,
		// Read ready. This signal indicates that the master can
    		// accept the read data and response information.
		input wire  S_AXI_RREADY
	);

	// AXI4LITE signals
	reg [C_S_AXI_ADDR_WIDTH-1 : 0] 	axi_awaddr;
	reg  	axi_awready;
	reg  	axi_wready;
	reg [1 : 0] 	axi_bresp;
	reg  	axi_bvalid;
	reg [C_S_AXI_ADDR_WIDTH-1 : 0] 	axi_araddr;
	reg  	axi_arready;
	reg [C_S_AXI_DATA_WIDTH-1 : 0] 	axi_rdata;
	reg [1 : 0] 	axi_rresp;
	reg  	axi_rvalid;

	// Example-specific design signals
	// local parameter for addressing 32 bit / 64 bit C_S_AXI_DATA_WIDTH
	// ADDR_LSB is used for addressing 32/64 bit registers/memories
	// ADDR_LSB = 2 for 32 bits (n downto 2)
	// ADDR_LSB = 3 for 64 bits (n downto 3)
	localparam integer ADDR_LSB = (C_S_AXI_DATA_WIDTH/32) + 1;
	localparam integer OPT_MEM_ADDR_BITS = 4;
	//----------------------------------------------
	//-- Signals for user logic register space example
	//------------------------------------------------
	//-- Number of Slave Registers 22
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg0;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg1;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg2;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg3;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg4;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg5;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg6;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg7;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg8;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg9;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg10;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg11;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg12;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg13;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg14;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg15;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg16;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg17;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg18;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg19;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg20;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg21;
	// TAG_IN0-3: HAL writes the received tag here before CTRL_DONE for decrypt ICV verification
	// AXI offsets 0x58-0x64 ? gcm.v addresses 0x40-0x43 (tag_reg, = core_tag_in)
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg22;   // TAG_IN0 (MSW)
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg23;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg24;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg25;   // TAG_IN3 (LSW)
	// BLKCFG (AXI 0x68): attributes of the block sent by the next NEXT.
	//   [4:0] valid bytes 1..16 (0 = 16), [8] 1 = AAD block. Reset 0 = full data block.
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg26;
	// Stream mode lengths in bytes (AXI 0x6C AAD_LEN, 0x70 MSG_LEN)
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg27;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg28;
	// W1: identification and soft reset
	//   0x78 ID      (word 30) read-only 0x4147_434D "AGCM"
	//   0x7C VERSION (word 31) read-only [31:16] version, [15:0] feature flags
	//                          bit0 = soft reset present (CTRL[5])
	//   CTRL[5] (0x40) SRST: write 1 = 16-cycle reset of the GCM core, the command
	//   sequencer, the stream path and the status flags. Never stored: the whole
	//   CTRL register is cleared by that write, so it reads back 0 and a command
	//   bit in the same write is ignored. KEY/NONCE/TAG_IN/BLKCFG/LEN registers and
	//   the AXI-Lite handshake are not reset (the triggering write still gets BVALID).
	//   STATUS.BUSY reads 1 until the reset has finished.
	localparam [31:0] ID_VALUE      = 32'h4147_434D;  // "AGCM"
	localparam [31:0] VERSION_VALUE = 32'h0001_0001;  // v1, bit0 = soft reset
	localparam [4:0]  IDX_CTRL      = 5'h10;
	localparam integer CTRL_SRST_BIT = 5;
	wire     srst_wr;      // write to CTRL with SRST set
	wire     srst_busy;
	reg      core_rst_n;
	wire	 slv_reg_rden;
	wire	 slv_reg_wren;
	// STATUS (AXI 0x44), generated here so it is never stale:
	//  [0] READY     = !BUSY
	//  [1] VALID     = BLOCK0-3 hold the result of the last NEXT (cleared by NEXT/INIT)
	//  [2] TAG_READY = TAG0-3 hold the tag of the last DONE (cleared by DONE/INIT)
	//  [3] TAG_OK    = 0 (tag compare is done by the HAL)
	//  [4] BUSY      = a command is pending or being processed
	//  [5] ERR       = NEXT/DONE with no open session, or core did not respond (cleared by INIT)
	wire [31:0]  gcm_status_word;
	// Output latches (declared before use in the read mux - XSim rejects use-before-declaration)
	reg [127:0] ciphertext_latch;
	reg [127:0] tag_latch;
	reg [C_S_AXI_DATA_WIDTH-1:0]	 reg_data_out;
	integer	 byte_index;
	reg	 aw_en;

	// I/O Connections assignments

	assign S_AXI_AWREADY	= axi_awready;
	assign S_AXI_WREADY	= axi_wready;
	assign S_AXI_BRESP	= axi_bresp;
	assign S_AXI_BVALID	= axi_bvalid;
	assign S_AXI_ARREADY	= axi_arready;
	assign S_AXI_RDATA	= axi_rdata;
	assign S_AXI_RRESP	= axi_rresp;
	assign S_AXI_RVALID	= axi_rvalid;
	// Implement axi_awready generation
	// axi_awready is asserted for one S_AXI_ACLK clock cycle when both
	// S_AXI_AWVALID and S_AXI_WVALID are asserted. axi_awready is
	// de-asserted when reset is low.

	always @( posedge S_AXI_ACLK )
	begin
	  if ( S_AXI_ARESETN == 1'b0 )
	    begin
	      axi_awready <= 1'b0;
	      aw_en <= 1'b1;
	    end 
	  else
	    begin    
	      if (~axi_awready && S_AXI_AWVALID && S_AXI_WVALID && aw_en)
	        begin
	          // slave is ready to accept write address when 
	          // there is a valid write address and write data
	          // on the write address and data bus. This design 
	          // expects no outstanding transactions. 
	          axi_awready <= 1'b1;
	          aw_en <= 1'b0;
	        end
	        else if (S_AXI_BREADY && axi_bvalid)
	            begin
	              aw_en <= 1'b1;
	              axi_awready <= 1'b0;
	            end
	      else           
	        begin
	          axi_awready <= 1'b0;
	        end
	    end 
	end       

	// Implement axi_awaddr latching
	// This process is used to latch the address when both 
	// S_AXI_AWVALID and S_AXI_WVALID are valid. 

	always @( posedge S_AXI_ACLK )
	begin
	  if ( S_AXI_ARESETN == 1'b0 )
	    begin
	      axi_awaddr <= 0;
	    end 
	  else
	    begin    
	      if (~axi_awready && S_AXI_AWVALID && S_AXI_WVALID && aw_en)
	        begin
	          // Write Address latching 
	          axi_awaddr <= S_AXI_AWADDR;
	        end
	    end 
	end       

	// Implement axi_wready generation
	// axi_wready is asserted for one S_AXI_ACLK clock cycle when both
	// S_AXI_AWVALID and S_AXI_WVALID are asserted. axi_wready is 
	// de-asserted when reset is low. 

	always @( posedge S_AXI_ACLK )
	begin
	  if ( S_AXI_ARESETN == 1'b0 )
	    begin
	      axi_wready <= 1'b0;
	    end 
	  else
	    begin    
	      if (~axi_wready && S_AXI_WVALID && S_AXI_AWVALID && aw_en )
	        begin
	          // slave is ready to accept write data when 
	          // there is a valid write address and write data
	          // on the write address and data bus. This design 
	          // expects no outstanding transactions. 
	          axi_wready <= 1'b1;
	        end
	      else
	        begin
	          axi_wready <= 1'b0;
	        end
	    end 
	end       

	// Implement memory mapped register select and write logic generation
	// The write data is accepted and written to memory mapped registers when
	// axi_awready, S_AXI_WVALID, axi_wready and S_AXI_WVALID are asserted. Write strobes are used to
	// select byte enables of slave registers while writing.
	// These registers are cleared when reset (active low) is applied.
	// Slave register write enable is asserted when valid address and data are available
	// and the slave is ready to accept the write address and write data.
	assign slv_reg_wren = axi_wready && S_AXI_WVALID && axi_awready && S_AXI_AWVALID;
	assign srst_wr = slv_reg_wren && S_AXI_WSTRB[0] && S_AXI_WDATA[CTRL_SRST_BIT] &&
	                 (axi_awaddr[ADDR_LSB+OPT_MEM_ADDR_BITS:ADDR_LSB] == IDX_CTRL);

	always @( posedge S_AXI_ACLK )
	begin
	  if ( S_AXI_ARESETN == 1'b0 )
	    begin
	      slv_reg0 <= 0;
	      slv_reg1 <= 0;
	      slv_reg2 <= 0;
	      slv_reg3 <= 0;
	      slv_reg4 <= 0;
	      slv_reg5 <= 0;
	      slv_reg6 <= 0;
	      slv_reg7 <= 0;
	      slv_reg8 <= 0;
	      slv_reg9 <= 0;
	      slv_reg10 <= 0;
	      slv_reg11 <= 0;
	      slv_reg12 <= 0;
	      slv_reg13 <= 0;
	      slv_reg14 <= 0;
	      slv_reg15 <= 0;
	      slv_reg16 <= 0;
	      slv_reg17 <= 0;
	      slv_reg18 <= 0;
	      slv_reg19 <= 0;
	      slv_reg20 <= 0;
	      slv_reg21 <= 0;
	      slv_reg22 <= 0;
	      slv_reg23 <= 0;
	      slv_reg24 <= 0;
	      slv_reg25 <= 0;
	      slv_reg26 <= 0;
	      slv_reg27 <= 0;
	      slv_reg28 <= 0;
	    end 
	  else begin
	    if (slv_reg_wren)
	      begin
	        case ( axi_awaddr[ADDR_LSB+OPT_MEM_ADDR_BITS:ADDR_LSB] )
	          5'h00:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 0
	                slv_reg0[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h01:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 1
	                slv_reg1[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h02:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 2
	                slv_reg2[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h03:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 3
	                slv_reg3[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h04:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 4
	                slv_reg4[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h05:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 5
	                slv_reg5[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h06:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 6
	                slv_reg6[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h07:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 7
	                slv_reg7[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h08:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 8
	                slv_reg8[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h09:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 9
	                slv_reg9[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h0A:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 10
	                slv_reg10[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h0B:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 11
	                slv_reg11[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h0C:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 12
	                slv_reg12[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h0D:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 13
	                slv_reg13[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h0E:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 14
	                slv_reg14[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h0F:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 15
	                slv_reg15[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h10:  // CTRL  AXI 0x40
	            if (srst_wr)
	              slv_reg16 <= 0;   // soft reset: clear CTRL, drop any command bit in this write
	            else
	              for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	                if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                  // Slave register 16 (bit 5 = SRST is never stored)
	                  slv_reg16[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8] &
	                                                     ((byte_index == 0) ? ~(8'h1 << CTRL_SRST_BIT) : 8'hFF);
	                end
	          5'h11:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 17
	                slv_reg17[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h12:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 18
	                slv_reg18[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h13:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 19
	                slv_reg19[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h14:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 20
	                slv_reg20[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h15:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                slv_reg21[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          5'h16:  // TAG_IN0  AXI 0x58
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 )
	                slv_reg22[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	          5'h17:  // TAG_IN1  AXI 0x5C
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 )
	                slv_reg23[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	          5'h18:  // TAG_IN2  AXI 0x60
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 )
	                slv_reg24[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	          5'h19:  // TAG_IN3  AXI 0x64
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 )
	                slv_reg25[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	          5'h1A:  // BLKCFG   AXI 0x68
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 )
	                slv_reg26[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	          5'h1B:  // AAD_LEN  AXI 0x6C
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 )
	                slv_reg27[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	          5'h1C:  // MSG_LEN  AXI 0x70
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 )
	                slv_reg28[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	          default : begin
	                      slv_reg0 <= slv_reg0;
	                      slv_reg1 <= slv_reg1;
	                      slv_reg2 <= slv_reg2;
	                      slv_reg3 <= slv_reg3;
	                      slv_reg4 <= slv_reg4;
	                      slv_reg5 <= slv_reg5;
	                      slv_reg6 <= slv_reg6;
	                      slv_reg7 <= slv_reg7;
	                      slv_reg8 <= slv_reg8;
	                      slv_reg9 <= slv_reg9;
	                      slv_reg10 <= slv_reg10;
	                      slv_reg11 <= slv_reg11;
	                      slv_reg12 <= slv_reg12;
	                      slv_reg13 <= slv_reg13;
	                      slv_reg14 <= slv_reg14;
	                      slv_reg15 <= slv_reg15;
	                      slv_reg16 <= slv_reg16;
	                      slv_reg17 <= slv_reg17;
	                      slv_reg18 <= slv_reg18;
	                      slv_reg19 <= slv_reg19;
	                      slv_reg20 <= slv_reg20;
	                      slv_reg21 <= slv_reg21;
	                    end
	        endcase
	      end
	  end
	end    

	// Implement write response logic generation
	// The write response and response valid signals are asserted by the slave 
	// when axi_wready, S_AXI_WVALID, axi_wready and S_AXI_WVALID are asserted.  
	// This marks the acceptance of address and indicates the status of 
	// write transaction.

	always @( posedge S_AXI_ACLK )
	begin
	  if ( S_AXI_ARESETN == 1'b0 )
	    begin
	      axi_bvalid  <= 0;
	      axi_bresp   <= 2'b0;
	    end 
	  else
	    begin    
	      if (axi_awready && S_AXI_AWVALID && ~axi_bvalid && axi_wready && S_AXI_WVALID)
	        begin
	          // indicates a valid write response is available
	          axi_bvalid <= 1'b1;
	          axi_bresp  <= 2'b0; // 'OKAY' response 
	        end                   // work error responses in future
	      else
	        begin
	          if (S_AXI_BREADY && axi_bvalid) 
	            //check if bready is asserted while bvalid is high) 
	            //(there is a possibility that bready is always asserted high)   
	            begin
	              axi_bvalid <= 1'b0; 
	            end  
	        end
	    end
	end   

	// Implement axi_arready generation
	// axi_arready is asserted for one S_AXI_ACLK clock cycle when
	// S_AXI_ARVALID is asserted. axi_awready is 
	// de-asserted when reset (active low) is asserted. 
	// The read address is also latched when S_AXI_ARVALID is 
	// asserted. axi_araddr is reset to zero on reset assertion.

	always @( posedge S_AXI_ACLK )
	begin
	  if ( S_AXI_ARESETN == 1'b0 )
	    begin
	      axi_arready <= 1'b0;
	      axi_araddr  <= 32'b0;
	    end 
	  else
	    begin    
	      if (~axi_arready && S_AXI_ARVALID)
	        begin
	          // indicates that the slave has acceped the valid read address
	          axi_arready <= 1'b1;
	          // Read address latching
	          axi_araddr  <= S_AXI_ARADDR;
	        end
	      else
	        begin
	          axi_arready <= 1'b0;
	        end
	    end 
	end       

	// Implement axi_arvalid generation
	// axi_rvalid is asserted for one S_AXI_ACLK clock cycle when both 
	// S_AXI_ARVALID and axi_arready are asserted. The slave registers 
	// data are available on the axi_rdata bus at this instance. The 
	// assertion of axi_rvalid marks the validity of read data on the 
	// bus and axi_rresp indicates the status of read transaction.axi_rvalid 
	// is deasserted on reset (active low). axi_rresp and axi_rdata are 
	// cleared to zero on reset (active low).  
	always @( posedge S_AXI_ACLK )
	begin
	  if ( S_AXI_ARESETN == 1'b0 )
	    begin
	      axi_rvalid <= 0;
	      axi_rresp  <= 0;
	    end 
	  else
	    begin    
	      if (axi_arready && S_AXI_ARVALID && ~axi_rvalid)
	        begin
	          // Valid read data is available at the read data bus
	          axi_rvalid <= 1'b1;
	          axi_rresp  <= 2'b0; // 'OKAY' response
	        end   
	      else if (axi_rvalid && S_AXI_RREADY)
	        begin
	          // Read data is accepted by the master
	          axi_rvalid <= 1'b0;
	        end                
	    end
	end    

	// Implement memory mapped register select and read logic generation
	// Slave register read enable is asserted when valid address is available
	// and the slave is ready to accept the read address.
	assign slv_reg_rden = axi_arready & S_AXI_ARVALID & ~axi_rvalid;
	always @(*)
	begin
	      // Address decoding for reading registers
	      case ( axi_araddr[ADDR_LSB+OPT_MEM_ADDR_BITS:ADDR_LSB] )
	        5'h00   : reg_data_out <= slv_reg0;
	        5'h01   : reg_data_out <= slv_reg1;
	        5'h02   : reg_data_out <= slv_reg2;
	        5'h03   : reg_data_out <= slv_reg3;
	        5'h04   : reg_data_out <= slv_reg4;
	        5'h05   : reg_data_out <= slv_reg5;
	        5'h06   : reg_data_out <= slv_reg6;
	        5'h07   : reg_data_out <= slv_reg7;
	        5'h08   : reg_data_out <= slv_reg8;
	        5'h09   : reg_data_out <= slv_reg9;
	        5'h0A   : reg_data_out <= slv_reg10;
	        5'h0B   : reg_data_out <= slv_reg11;
	        5'h0C   : reg_data_out <= slv_reg12;
	        5'h0D   : reg_data_out <= slv_reg13;
	        5'h0E   : reg_data_out <= slv_reg14;
	        5'h0F   : reg_data_out <= slv_reg15;
	        5'h10   : reg_data_out <= slv_reg16;
	        5'h11   : reg_data_out <= slv_reg17;
	        5'h12   : reg_data_out <= slv_reg18;
	        5'h13   : reg_data_out <= slv_reg19;
	        5'h14   : reg_data_out <= slv_reg20;
	        5'h15   : reg_data_out <= slv_reg21;
	        5'h1A   : reg_data_out <= slv_reg26;
	        5'h1B   : reg_data_out <= slv_reg27;
	        5'h1C   : reg_data_out <= slv_reg28;
	        5'h1E   : reg_data_out <= ID_VALUE;        // 0x78 ID (read-only)
	        5'h1F   : reg_data_out <= VERSION_VALUE;   // 0x7C VERSION (read-only)
	        default : reg_data_out <= 0;
	      endcase
	      
	      		// STATUS - live from gcm.v
		if (axi_araddr[ADDR_LSB+OPT_MEM_ADDR_BITS:ADDR_LSB] == 5'h11)
			reg_data_out <= gcm_status_word;
			
		// BLOCK0-3 - latched ciphertext
		if (axi_araddr[ADDR_LSB+OPT_MEM_ADDR_BITS:ADDR_LSB] == 5'h08) reg_data_out <= ciphertext_latch[127:96];
		if (axi_araddr[ADDR_LSB+OPT_MEM_ADDR_BITS:ADDR_LSB] == 5'h09) reg_data_out <= ciphertext_latch[95:64];
		if (axi_araddr[ADDR_LSB+OPT_MEM_ADDR_BITS:ADDR_LSB] == 5'h0A) reg_data_out <= ciphertext_latch[63:32];
		if (axi_araddr[ADDR_LSB+OPT_MEM_ADDR_BITS:ADDR_LSB] == 5'h0B) reg_data_out <= ciphertext_latch[31:0];
	    
	    // TAG0-3 - latched tag
		if (axi_araddr[ADDR_LSB+OPT_MEM_ADDR_BITS:ADDR_LSB] == 5'h12) reg_data_out <= tag_latch[127:96];
		if (axi_araddr[ADDR_LSB+OPT_MEM_ADDR_BITS:ADDR_LSB] == 5'h13) reg_data_out <= tag_latch[95:64];
		if (axi_araddr[ADDR_LSB+OPT_MEM_ADDR_BITS:ADDR_LSB] == 5'h14) reg_data_out <= tag_latch[63:32];
		if (axi_araddr[ADDR_LSB+OPT_MEM_ADDR_BITS:ADDR_LSB] == 5'h15) reg_data_out <= tag_latch[31:0];
	end

	// Output register or memory read data
	always @( posedge S_AXI_ACLK )
	begin
	  if ( S_AXI_ARESETN == 1'b0 )
	    begin
	      axi_rdata  <= 0;
	    end 
	  else
	    begin    
	      // When there is a valid read address (S_AXI_ARVALID) with 
	      // acceptance of read address by the slave (axi_arready), 
	      // output the read dada 
	      if (slv_reg_rden)
	        begin
	          axi_rdata <= reg_data_out;     // register read data
	        end   
	    end
	end    

	// Add user logic here

	//----------------------------------------------------------------
	// Register map (slv_reg index ? function)
	// slv_reg0-7   : KEY0-KEY7     (AXI offset 0x00-0x1C)
	// slv_reg8-11  : BLOCK0-BLOCK3 (AXI offset 0x20-0x2C) - plaintext in
	// slv_reg12-15 : NONCE0-NONCE3 (AXI offset 0x30-0x3C)
	// slv_reg16    : CTRL          (AXI offset 0x40) bit[0]=init, bit[1]=next, bit[2]=done, bit[3]=decrypt,
	//                              bit[4]=stream, bit[5]=soft reset (write-only, self-clearing)
	// slv_reg17    : STATUS        (AXI offset 0x44) - READ ONLY, driven by gcm.v
	// slv_reg18-21 : TAG0-TAG3     (AXI offset 0x48-0x54) - READ ONLY, driven by gcm.v
	// slv_reg22-25 : TAG_IN0-3     (AXI offset 0x58-0x64)
	// slv_reg26    : BLKCFG        (AXI offset 0x68)
	// slv_reg27-28 : AAD_LEN, MSG_LEN (AXI offset 0x6C, 0x70)
	// ID           : 0x4147_434D   (AXI offset 0x78) - READ ONLY
	// VERSION      : 0x0001_0001   (AXI offset 0x7C) - READ ONLY, bit0 = soft reset present
	//----------------------------------------------------------------

	// GCM core bus interface
	reg          gcm_cs;
	reg          gcm_we;
	reg  [7:0]   gcm_address;
	reg  [31:0]  gcm_write_data;
	wire [31:0]  gcm_read_data;
	wire [5:0]   gcm_core_status;
	wire         core_busy       = gcm_core_status[4];
	wire         core_in_session = gcm_core_status[5];


	//----------------------------------------------------------------
	// Soft reset (CTRL[5]): 16-cycle core reset. core_rst_n comes straight
	// from a flop because aes_key_mem uses it as an asynchronous reset
	// (must be glitch-free). The srst_wr term starts the reset in the cycle
	// after the write, so a command latched in that same cycle cannot leak out.
	//----------------------------------------------------------------
	reg [3:0] srst_cnt;
	always @(posedge S_AXI_ACLK) begin
		if (!S_AXI_ARESETN)        srst_cnt <= 4'd0;
		else if (srst_wr)          srst_cnt <= 4'hF;
		else if (srst_cnt != 4'd0) srst_cnt <= srst_cnt - 1'b1;
	end
	always @(posedge S_AXI_ACLK)
		core_rst_n <= S_AXI_ARESETN && !srst_wr && (srst_cnt == 4'd0);

	assign srst_busy = !core_rst_n || (srst_cnt != 4'd0);

	// CTRL edge detection - detect rising edge on each CTRL bit
	// (cleared by the soft reset; CTRL itself is cleared by the SRST write,
	// so no stale level can produce an edge when the reset ends)
	reg [4:0] ctrl_prev;
	always @(posedge S_AXI_ACLK)
		if (!core_rst_n) ctrl_prev <= 5'h0;
		else             ctrl_prev <= slv_reg16[4:0];

	wire init_pulse = slv_reg16[0] & ~ctrl_prev[0];
	wire next_pulse = slv_reg16[1] & ~ctrl_prev[1];
	wire done_pulse = slv_reg16[2] & ~ctrl_prev[2];
	wire stream_pulse = slv_reg16[4] & ~ctrl_prev[4];   // CTRL[4] STREAM


	//----------------------------------------------------------------
	// GCM sequencing FSM
	//----------------------------------------------------------------
	localparam [4:0]
		GCM_IDLE   = 5'd0,
		GCM_CFG    = 5'd1,
		GCM_KEY0   = 5'd2,
		GCM_KEY1   = 5'd3,
		GCM_KEY2   = 5'd4,
		GCM_KEY3   = 5'd5,
		GCM_KEY4   = 5'd6,
		GCM_KEY5   = 5'd7,
		GCM_KEY6   = 5'd8,
		GCM_KEY7   = 5'd9,
		GCM_NONCE0 = 5'd10,
		GCM_NONCE1 = 5'd11,
		GCM_NONCE2 = 5'd12,
		GCM_NONCE3 = 5'd13,
		GCM_INIT   = 5'd14,
		GCM_BLOCK0 = 5'd15,
		GCM_BLOCK1 = 5'd16,
		GCM_BLOCK2 = 5'd17,
		GCM_BLOCK3 = 5'd18,
		GCM_NEXT   = 5'd19,
		GCM_DONE   = 5'd20,
		GCM_RD_B0  = 5'd21,
		GCM_RD_B1  = 5'd22,
		GCM_RD_B2  = 5'd23,
		GCM_RD_B3  = 5'd24,
		GCM_RD_T0  = 5'd25,
		GCM_RD_T1  = 5'd26,
		GCM_RD_T2  = 5'd27,
		GCM_RD_T3  = 5'd28,
		GCM_RD_B4 = 5'd29,
        GCM_RD_T4 = 5'd30,
        GCM_WAIT_VALID = 5'd31;

    // 6-bit extension for GCM_WAIT_TAG_DONE - same skip+poll logic as
    // GCM_WAIT_VALID but waits for tag AES(K,J0) in CTRL_WAIT_TAG to finish,
    // then transitions to GCM_RD_T0 instead of GCM_RD_B0.
    localparam GCM_WAIT_TAG_DONE = 6'd32;
    // TAG_IN write states - run between GCM_NONCE3 and GCM_INIT.
    // Writes slv_reg22-25 to gcm.v tag_reg (0x40-0x43) = core_tag_in
    // for decrypt ICV verification. In encrypt mode these are zeroed.
    localparam GCM_TAGIN0 = 6'd33;
    localparam GCM_TAGIN1 = 6'd34;
    localparam GCM_TAGIN2 = 6'd35;
    localparam GCM_TAGIN3 = 6'd36;
    // Wait for gcm_core to finish key schedule + H after INIT.
    localparam GCM_WAIT_INIT = 6'd37;
    // Write BLKCFG (valid bytes, AAD flag) to gcm.v before NEXT.
    localparam GCM_BLKCFG    = 6'd38;
    // Stream mode: s_axis feeds the core's stream port; results and the tag leave
    // on m_axis concurrently (pipelined core, one beat per cycle).
    localparam GCM_S_RUN      = 6'd39;

	reg [5:0] gcm_state;
	reg [2:0] wv_cnt;   // skip counter inside GCM_WAIT_VALID (pipeline warm-up)
	reg       mode_dec; // CTRL[3] sampled at INIT: 1 = decrypt, 0 = encrypt
	// CTRL rising edges are latched until the FSM and core can accept them;
	// previously a pulse arriving while either was busy was silently lost.
	reg       pend_init, pend_next, pend_done, pend_dec;
	reg       valid_flag, tag_flag, err_flag, seen_busy;
	// Stream mode state
	reg        pend_stream, stream_mode;
	reg [31:0] rem_aad, rem_msg;   // bytes still to feed to the core
	reg [32:0] out_left;           // message result beats still to send
	reg        done_sent, tag_seen, core_s_done;

	// AXIS lane order (byte 0 in tdata[7:0]) <-> core order (byte 0 in [127:120])
	function [127:0] bswap128(input [127:0] x);
		integer i;
		begin
			for (i = 0; i < 16; i = i + 1) bswap128[8*i +: 8] = x[8*(15-i) +: 8];
		end
	endfunction

	wire         stream_more = (rem_aad != 32'h0) || (rem_msg != 32'h0);
	wire         in_run      = (gcm_state == GCM_S_RUN);
	wire         core_s_ready, core_o_valid;
	wire [127:0] core_o_data, core_tag_direct;
	wire         core_s_valid = in_run && stream_more && s_axis_tvalid;
	assign       s_axis_tready = in_run && stream_more && core_s_ready;
	wire         s_fire      = core_s_valid & core_s_ready;
	wire [31:0]  s_rem       = (rem_aad != 32'h0) ? rem_aad : rem_msg;
	wire [4:0]   s_beat_n    = (s_rem >= 32'd16) ? 5'd16 : s_rem[4:0];
	wire         data_phase  = (out_left != 33'h0);
	assign       m_axis_tvalid = in_run && (data_phase ? core_o_valid : tag_seen);
	assign       m_axis_tlast  = in_run && !data_phase && tag_seen;
	assign       m_axis_tdata  = bswap128(data_phase ? core_o_data : tag_latch);
	wire         core_o_ready = in_run && data_phase && m_axis_tready;
	wire         o_fire      = core_o_valid & core_o_ready;
	// Full tkeep on every beat: AXI DMA S2MM accepts a partial tkeep only on the
	// tlast beat. Bytes beyond MSG_LEN in the last block are zero (core mask).
	assign m_axis_tkeep  = 16'hFFFF;
	wire      gcm_busy = pend_init | pend_next | pend_done | pend_stream | init_pulse |
	                     next_pulse | done_pulse | stream_pulse | (gcm_state != GCM_IDLE) | core_busy |
	                     srst_busy;
	assign gcm_status_word = {26'h0, err_flag, gcm_busy, 1'b0,
	                          tag_flag & ~done_pulse & ~init_pulse,
	                          valid_flag & ~next_pulse & ~init_pulse, ~gcm_busy};

	always @(posedge S_AXI_ACLK) begin
		if (~core_rst_n) begin
			gcm_state        <= GCM_IDLE;
			gcm_cs           <= 1'b0;
			gcm_we           <= 1'b0;
			gcm_address      <= 8'h00;
			gcm_write_data   <= 32'h0;
			ciphertext_latch <= 128'h0;
			tag_latch        <= 128'h0;
			wv_cnt           <= 3'h0;
			mode_dec         <= 1'b0;
			pend_init <= 1'b0; pend_next <= 1'b0; pend_done <= 1'b0; pend_dec <= 1'b0;
			valid_flag <= 1'b0; tag_flag <= 1'b0; err_flag <= 1'b0; seen_busy <= 1'b0;
			pend_stream <= 1'b0; stream_mode <= 1'b0;
			rem_aad <= 32'h0; rem_msg <= 32'h0; out_left <= 33'h0;
			done_sent <= 1'b0; tag_seen <= 1'b0; core_s_done <= 1'b0;
		end else begin
			// Default: no transaction
			gcm_cs <= 1'b0;
			gcm_we <= 1'b0;

			// Latch CTRL edges. Assignments inside the case below (dispatch) win.
			if (init_pulse) begin
				pend_init <= 1'b1; pend_dec <= slv_reg16[3];
				pend_next <= 1'b0; pend_done <= 1'b0; pend_stream <= 1'b0;  // INIT supersedes queued ops
				valid_flag <= 1'b0; tag_flag <= 1'b0; err_flag <= 1'b0;
			end
			if (next_pulse) begin pend_next <= 1'b1; valid_flag <= 1'b0; end
			if (done_pulse) begin pend_done <= 1'b1; tag_flag   <= 1'b0; end
			if (stream_pulse) begin pend_stream <= 1'b1; valid_flag <= 1'b0; tag_flag <= 1'b0; end

			case (gcm_state)

				GCM_IDLE: begin
					// Poll STATUS from gcm.v every idle cycle
					gcm_cs         <= 1'b1;
					gcm_we         <= 1'b0;
					gcm_address    <= 8'h09;

					// Dispatch one pending command once the core can accept it.
					if (!core_busy) begin
						if (pend_init) begin
							pend_init <= 1'b0; mode_dec <= pend_dec;
							gcm_state <= GCM_CFG;
						end else if (pend_next) begin
							pend_next <= 1'b0;
							if (core_in_session) gcm_state <= GCM_BLOCK0;
							else                 err_flag  <= 1'b1;
						end else if (pend_done) begin
							pend_done <= 1'b0;
							if (core_in_session) gcm_state <= GCM_DONE;
							else                 err_flag  <= 1'b1;
						end else if (pend_stream) begin
							pend_stream <= 1'b0;
							if (core_in_session) begin
								stream_mode <= 1'b1;
								rem_aad     <= slv_reg27;
								rem_msg     <= slv_reg28;
								out_left    <= {1'b0, slv_reg28[31:4]} + {32'h0, (slv_reg28[3:0] != 4'h0)};
								done_sent   <= 1'b0;
								tag_seen    <= 1'b0;
								core_s_done <= 1'b0;
								gcm_state   <= GCM_S_RUN;
							end else
								err_flag <= 1'b1;
						end
					end
				end

				GCM_CFG: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h0A;
					// gcm.v CONFIG: CONFIG_ENCDEC_BIT=0, CONFIG_KEYLEN_BIT=1
					// 0x03 = bit[0]=encdec=1(encrypt) + bit[1]=keylen=1(AES-256)
					// Always hardcode - encdec is irrelevant (decipher path removed),
					// keylen MUST be 1 or key_mem only runs 10 rounds (AES-128).
					// bit[0] encdec: 1 = encrypt, 0 = decrypt (selects GHASH input in gcm_core)
					gcm_write_data <= {30'h0, 1'b1, ~mode_dec};
					gcm_state <= GCM_KEY0;
				end
				GCM_KEY0: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h10;
					gcm_write_data <= slv_reg0;
					gcm_state <= GCM_KEY1;
				end

				GCM_KEY1: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h11;
					gcm_write_data <= slv_reg1;
					gcm_state <= GCM_KEY2;
				end

				GCM_KEY2: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h12;
					gcm_write_data <= slv_reg2;
					gcm_state <= GCM_KEY3;
				end

				GCM_KEY3: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h13;
					gcm_write_data <= slv_reg3;
					gcm_state <= GCM_KEY4;
				end

				GCM_KEY4: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h14;
					gcm_write_data <= slv_reg4;
					gcm_state <= GCM_KEY5;
				end

				GCM_KEY5: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h15;
					gcm_write_data <= slv_reg5;
					gcm_state <= GCM_KEY6;
				end

				GCM_KEY6: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h16;
					gcm_write_data <= slv_reg6;
					gcm_state <= GCM_KEY7;
				end

				GCM_KEY7: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h17;
					gcm_write_data <= slv_reg7;
					gcm_state <= GCM_NONCE0;
				end

				GCM_NONCE0: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h30;
					gcm_write_data <= slv_reg12;
					gcm_state <= GCM_NONCE1;
				end

				GCM_NONCE1: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h31;
					gcm_write_data <= slv_reg13;
					gcm_state <= GCM_NONCE2;
				end

				GCM_NONCE2: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h32;
					gcm_write_data <= slv_reg14;
					gcm_state <= GCM_NONCE3;
				end

				GCM_NONCE3: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h33;
					gcm_write_data <= slv_reg15;
					gcm_state <= GCM_TAGIN0;  // write TAG_IN before INIT
				end

				// Write received tag (slv_reg22-25) to gcm.v tag_reg (0x40-0x43).
				// In encrypt mode the HAL leaves these zero; they're ignored by gcm_core.
				// In decrypt mode the HAL writes the received tag here before CTRL_INIT
				// so gcm_core can compare it against the computed tag (core_tag_correct).
				GCM_TAGIN0: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h40;
					gcm_write_data <= slv_reg22;
					gcm_state <= GCM_TAGIN1;
				end
				GCM_TAGIN1: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h41;
					gcm_write_data <= slv_reg23;
					gcm_state <= GCM_TAGIN2;
				end
				GCM_TAGIN2: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h42;
					gcm_write_data <= slv_reg24;
					gcm_state <= GCM_TAGIN3;
				end
				GCM_TAGIN3: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h43;
					gcm_write_data <= slv_reg25;
					gcm_state <= GCM_INIT;
				end

				GCM_INIT: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h08;
					gcm_write_data <= 32'h01;
					gcm_state <= GCM_WAIT_INIT;
					wv_cnt    <= 3'h0;
					seen_busy <= 1'b0;
				end

				GCM_BLOCK0: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h20;
					gcm_write_data <= slv_reg8;
					gcm_state <= GCM_BLOCK1;
				end

				GCM_BLOCK1: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h21;
					gcm_write_data <= slv_reg9;
					gcm_state <= GCM_BLOCK2;
				end

				GCM_BLOCK2: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h22;
					gcm_write_data <= slv_reg10;
					gcm_state <= GCM_BLOCK3;
				end

				GCM_BLOCK3: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h23;
					gcm_write_data <= slv_reg11;
					gcm_state <= GCM_BLKCFG;
				end

				GCM_NEXT: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h08;
					gcm_write_data <= 32'h02;
					gcm_state <= GCM_WAIT_VALID;
					wv_cnt    <= 3'h0;   // reset skip counter
					seen_busy <= 1'b0;
				end

				GCM_WAIT_VALID: begin
					// Wait for gcm_core to accept NEXT (busy) and finish the block.
					gcm_cs         <= 1'b1;
					gcm_we         <= 1'b0;
					gcm_address    <= 8'h09;
					// Done when the core has been busy and returned to WAIT_AES:
					// ciphertext_reg then holds block_in ^ E(K, ctr).
					if (core_busy) seen_busy <= 1'b1;
					else if (seen_busy) gcm_state <= GCM_RD_B0;
					else if (wv_cnt == 3'd7) begin err_flag <= 1'b1; gcm_state <= GCM_IDLE; end
					else wv_cnt <= wv_cnt + 1'b1;
				end

				GCM_RD_B0: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b0;
					gcm_address <= 8'h20;
					gcm_state <= GCM_RD_B1;
				end

				GCM_RD_B1: begin
					ciphertext_latch[127:96] <= gcm_read_data;
					gcm_cs <= 1'b1; gcm_we <= 1'b0;
					gcm_address <= 8'h21;
					gcm_state <= GCM_RD_B2;
				end

				GCM_RD_B2: begin
					ciphertext_latch[95:64] <= gcm_read_data;
					gcm_cs <= 1'b1; gcm_we <= 1'b0;
					gcm_address <= 8'h22;
					gcm_state <= GCM_RD_B3;
				end

				GCM_RD_B3: begin
					ciphertext_latch[63:32] <= gcm_read_data;
					gcm_cs <= 1'b1; gcm_we <= 1'b0;
					gcm_address <= 8'h23;
					gcm_state <= GCM_RD_B4;
				end
				
				GCM_RD_B4: begin
                ciphertext_latch[31:0] <= gcm_read_data;
                gcm_cs <= 1'b0; gcm_we <= 1'b0;
                valid_flag <= 1'b1; gcm_state <= GCM_IDLE;
                end

				GCM_DONE: begin
					// Write done=1 to gcm.v CTRL (address 0x08, bit[2]).
					// gcm_core in CTRL_WAIT_AES sees done=1 ? goes to CTRL_DONE
					// ? fires aes_next=1 on J0 ? CTRL_WAIT_TAG (~71 cycles).
					// Must NOT read tag registers yet - wait in GCM_WAIT_TAG_DONE.
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h08;
					gcm_write_data <= 32'h04;
					gcm_state <= GCM_WAIT_TAG_DONE;
					wv_cnt    <= 3'h0;   // reset skip counter for tag wait
					seen_busy <= 1'b0;
				end

				GCM_WAIT_TAG_DONE: begin
					// Wait for gcm_core to accept DONE (busy) and finish the tag.
					gcm_cs         <= 1'b1;
					gcm_we         <= 1'b0;
					gcm_address    <= 8'h09;
					// Done when the core has been busy and returned to IDLE:
					// tag_final_reg is valid, gcm.v tag_reg follows one cycle later.
					if (core_busy) seen_busy <= 1'b1;
					else if (seen_busy) gcm_state <= GCM_RD_T0;
					else if (wv_cnt == 3'd7) begin err_flag <= 1'b1; gcm_state <= GCM_IDLE; end
					else wv_cnt <= wv_cnt + 1'b1;
				end

				GCM_RD_T0: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b0;
					gcm_address <= 8'h40;
					gcm_state <= GCM_RD_T1;
				end

				GCM_RD_T1: begin
					tag_latch[127:96] <= gcm_read_data;
					gcm_cs <= 1'b1; gcm_we <= 1'b0;
					gcm_address <= 8'h41;
					gcm_state <= GCM_RD_T2;
				end

				GCM_RD_T2: begin
					tag_latch[95:64] <= gcm_read_data;
					gcm_cs <= 1'b1; gcm_we <= 1'b0;
					gcm_address <= 8'h42;
					gcm_state <= GCM_RD_T3;
				end

				GCM_RD_T3: begin
					tag_latch[63:32] <= gcm_read_data;
					gcm_cs <= 1'b1; gcm_we <= 1'b0;
					gcm_address <= 8'h43;
					gcm_state <= GCM_RD_T4;
				end
				
				GCM_RD_T4: begin
                tag_latch[31:0] <= gcm_read_data;
                tag_flag <= 1'b1;
                gcm_cs <= 1'b0; gcm_we <= 1'b0;
                gcm_state <= GCM_IDLE;
                end

				GCM_BLKCFG: begin
					gcm_cs <= 1'b1; gcm_we <= 1'b1;
					gcm_address    <= 8'h0b;
					gcm_write_data <= {23'h0, slv_reg26[8], 3'h0, slv_reg26[4:0]};
					gcm_state <= GCM_NEXT;
				end

				GCM_WAIT_INIT: begin
					if (core_busy) seen_busy <= 1'b1;
					else if (seen_busy) gcm_state <= GCM_IDLE;
					else if (wv_cnt == 3'd7) begin err_flag <= 1'b1; gcm_state <= GCM_IDLE; end
					else wv_cnt <= wv_cnt + 1'b1;
				end

				// ---- stream mode: the core's stream port runs on its own, one beat per
				// cycle; this state only counts bytes and moves the tag
				GCM_S_RUN: begin
					core_s_done <= 1'b0;
					if (s_fire) begin                          // input beat accepted by the core
						if (rem_aad != 32'h0) rem_aad <= (rem_aad >= 32'd16) ? rem_aad - 32'd16 : 32'h0;
						else                  rem_msg <= (rem_msg >= 32'd16) ? rem_msg - 32'd16 : 32'h0;
					end
					if (!stream_more && !done_sent) begin      // all blocks in: compute tag
						done_sent   <= 1'b1;
						core_s_done <= 1'b1;
					end
					if (o_fire) begin                          // message result beat sent
						out_left         <= out_left - 33'd1;
						ciphertext_latch <= core_o_data;
					end
					if (done_sent && !tag_seen && gcm_core_status[2]) begin   // core tag_ready
						tag_seen  <= 1'b1;
						tag_latch <= core_tag_direct;
						tag_flag  <= 1'b1;
					end
					if (m_axis_tvalid && m_axis_tready && !data_phase) begin  // tag beat sent
						stream_mode <= 1'b0;
						gcm_state   <= GCM_IDLE;
					end
				end

				default: gcm_state <= GCM_IDLE;

			endcase
		end
	end

	//----------------------------------------------------------------
	// gcm.v instantiation
	//----------------------------------------------------------------
	gcm gcm_inst (
		.clk        (S_AXI_ACLK),
		.reset_n    (core_rst_n),
		.cs         (gcm_cs),
		.we         (gcm_we),
		.address    (gcm_address),
		.write_data (gcm_write_data),
		.read_data  (gcm_read_data),
		.core_status(gcm_core_status),
		.s_valid    (core_s_valid),
		.s_ready    (core_s_ready),
		.s_data     (bswap128(s_axis_tdata)),
		.s_aad      (rem_aad != 32'h0),
		.s_blen     (s_beat_n),
		.s_done     (core_s_done),
		.o_valid    (core_o_valid),
		.o_data     (core_o_data),
		.o_ready    (core_o_ready),
		.tag_direct (core_tag_direct)
	);
	// User logic ends

	endmodule