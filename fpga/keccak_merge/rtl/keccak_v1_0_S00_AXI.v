`timescale 1 ns / 1 ps

	module keccak_v1_0_S00_AXI #
	(
		// Users to add parameters here

		// User parameters ends
		// Do not modify the parameters beyond this line

		// Width of S_AXI data bus
		parameter integer C_S_AXI_DATA_WIDTH	= 32,
		// Width of S_AXI address bus
		parameter integer C_S_AXI_ADDR_WIDTH	= 5
	)
	(
		// Users to add ports here
		input  wire [63:0] s_axis_tdata,
		input  wire [7:0]  s_axis_tkeep,
		input  wire        s_axis_tlast,
		input  wire        s_axis_tvalid,
		output wire        s_axis_tready,
		output wire [63:0] m_axis_tdata,
		output wire [7:0]  m_axis_tkeep,
		output wire        m_axis_tlast,
		output wire        m_axis_tvalid,
		input  wire        m_axis_tready,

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
	localparam integer OPT_MEM_ADDR_BITS = 2;
	//----------------------------------------------
	//-- Signals for user logic register space example
	//------------------------------------------------
	//-- Number of Slave Registers 8 (only 0..3 are storage; 4 = CTRL, 5 = reserved, 6 = ID, 7 = VERSION)
	localparam [31:0] ID_VALUE      = 32'h4B45_4343;  // "KECC"
	localparam [31:0] VERSION_VALUE = 32'h0001_0001;  // [31:16] version 1, [15:0] features: bit0 = soft reset (CTRL[0])
	localparam [2:0]  IDX_STATUS    = 3'h2;
	localparam [2:0]  IDX_CTRL      = 3'h4;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg0;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg1;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg2;
	reg [C_S_AXI_DATA_WIDTH-1:0]	slv_reg3;
	wire	 slv_reg_rden;
	wire	 slv_reg_wren;
	reg [C_S_AXI_DATA_WIDTH-1:0]	 reg_data_out;
	integer	 byte_index;
	wire [31:0] status_w;
	wire        srst_busy;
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

	always @( posedge S_AXI_ACLK )
	begin
	  if ( S_AXI_ARESETN == 1'b0 )
	    begin
	      slv_reg0 <= 0;
	      slv_reg1 <= 0;
	      slv_reg2 <= 0;
	      slv_reg3 <= 0;
	    end 
	  else begin
	    if (slv_reg_wren)
	      begin
	        case ( axi_awaddr[ADDR_LSB+OPT_MEM_ADDR_BITS:ADDR_LSB] )
	          3'h0:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes
	                // Slave register 0
	                slv_reg0[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end
	          3'h1:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 1
	                slv_reg1[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          3'h2:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes 
	                // Slave register 2
	                slv_reg2[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end  
	          3'h3:
	            for ( byte_index = 0; byte_index <= (C_S_AXI_DATA_WIDTH/8)-1; byte_index = byte_index+1 )
	              if ( S_AXI_WSTRB[byte_index] == 1 ) begin
	                // Respective byte enables are asserted as per write strobes
	                // Slave register 3
	                slv_reg3[(byte_index*8) +: 8] <= S_AXI_WDATA[(byte_index*8) +: 8];
	              end
	          // 3'h4 CTRL: not stored (write-only pulse, see soft reset below)
	          // 3'h5 reserved, 3'h6 ID, 3'h7 VERSION: read-only, writes ignored
	          default : begin
	                      slv_reg0 <= slv_reg0;
	                      slv_reg1 <= slv_reg1;
	                      slv_reg2 <= slv_reg2;
	                      slv_reg3 <= slv_reg3;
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
	        3'h0   : reg_data_out <= slv_reg0;                 // 0x00 MODE
	        3'h1   : reg_data_out <= slv_reg1;                 // 0x04 OUT_LANES
	        3'h2   : reg_data_out <= status_w;                 // 0x08 STATUS
	        3'h3   : reg_data_out <= slv_reg3;                 // 0x0C SCRATCH
	        3'h4   : reg_data_out <= {31'd0, srst_busy};       // 0x10 CTRL  ([0] reads 1 while soft reset is in progress)
	        3'h6   : reg_data_out <= ID_VALUE;                 // 0x18 ID
	        3'h7   : reg_data_out <= VERSION_VALUE;            // 0x1C VERSION
	        default : reg_data_out <= 0;                       // 0x14 reserved
	      endcase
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
	// ---------------------------------------------------------------
	// registers -> core configuration
	//   slv_reg0 = MODE (0 SHA3-224, 1 SHA3-256, 2 SHA3-384, 3 SHA3-512, 4 SHAKE128, 5 SHAKE256)
	//   slv_reg1 = OUT_LANES (1..127)
	//   slv_reg2 = STATUS: [0] sticky FIFO overflow (write 1 to clear), [1] FIFO not empty, [24:16] FIFO level
	//   slv_reg3 = SCRATCH (no hardware function)
	//   0x10 CTRL   : write 1 to [0] = soft reset (self-clearing, not stored); read [0] = reset in progress
	//   0x14        : reserved, reads 0
	//   0x18 ID     : 0x4B45_4343 "KECC" (read-only)
	//   0x1C VERSION: 0x0001_0001 (read-only) [31:16] version, [15:0] feature flags, bit0 = soft reset present
	// ---------------------------------------------------------------

	// ---------------------------------------------------------------
	// soft reset: a write with WDATA[0] = 1 to CTRL gives a 16-cycle reset
	// of the core, the input-stream adapter and the output FIFO.
	// MODE, OUT_LANES, SCRATCH and the AXI-Lite handshake are NOT reset,
	// so the write that triggers it still completes (BVALID is returned).
	// core_rst_n comes straight from a flop because SHA3_v2 uses it as an
	// asynchronous reset (must be glitch-free).
	// ---------------------------------------------------------------
	wire srst_req = slv_reg_wren && S_AXI_WSTRB[0] && S_AXI_WDATA[0] &&
	                (axi_awaddr[ADDR_LSB+OPT_MEM_ADDR_BITS:ADDR_LSB] == IDX_CTRL);

	reg [3:0] srst_cnt;
	reg       core_rst_n;
	always @(posedge S_AXI_ACLK) begin
		if (!S_AXI_ARESETN)       srst_cnt <= 4'd0;
		else if (srst_req)        srst_cnt <= 4'hF;
		else if (srst_cnt != 4'd0) srst_cnt <= srst_cnt - 1'b1;
	end
	always @(posedge S_AXI_ACLK)
		core_rst_n <= S_AXI_ARESETN && !srst_req && (srst_cnt == 4'd0);

	assign srst_busy = !core_rst_n || (srst_cnt != 4'd0);

	wire [2:0] mode_r = slv_reg0[2:0];
	wire [6:0] ol_r   = slv_reg1[6:0];

	reg [4:0] num_lanes_c;
	reg [7:0] pad_c;
	always @(*) begin
		case (mode_r)
			3'd0:    begin num_lanes_c = 5'd18; pad_c = 8'h06; end   // SHA3-224
			3'd1:    begin num_lanes_c = 5'd17; pad_c = 8'h06; end   // SHA3-256
			3'd2:    begin num_lanes_c = 5'd13; pad_c = 8'h06; end   // SHA3-384
			3'd3:    begin num_lanes_c = 5'd9;  pad_c = 8'h06; end   // SHA3-512
			3'd4:    begin num_lanes_c = 5'd21; pad_c = 8'h1F; end   // SHAKE128
			3'd5:    begin num_lanes_c = 5'd17; pad_c = 8'h1F; end   // SHAKE256
			default: begin num_lanes_c = 5'd17; pad_c = 8'h06; end
		endcase
	end

	// ---------------------------------------------------------------
	// input stream -> core (adds the empty last word for whole-word messages)
	// ---------------------------------------------------------------
	wire core_ready;
	reg  st_extra;

	wire [3:0] nbytes = s_axis_tkeep[0] + s_axis_tkeep[1] + s_axis_tkeep[2] + s_axis_tkeep[3] +
	                    s_axis_tkeep[4] + s_axis_tkeep[5] + s_axis_tkeep[6] + s_axis_tkeep[7];
	wire full_last = s_axis_tlast && (nbytes == 4'd8);
	wire part_last = s_axis_tlast && (nbytes != 4'd8);

	wire        core_valid = st_extra ? 1'b1  : s_axis_tvalid;
	wire [63:0] core_data  = st_extra ? 64'd0 : s_axis_tdata;
	wire        core_last  = st_extra ? 1'b1  : part_last;
	wire [2:0]  core_lwb   = st_extra ? 3'd0  : (part_last ? nbytes[2:0] : 3'd0);

	// held low while the core is in reset so no input word is accepted and lost
	assign s_axis_tready = core_ready && !st_extra && core_rst_n;

	always @(posedge S_AXI_ACLK) begin
		if (!core_rst_n)
			st_extra <= 1'b0;
		else if (st_extra) begin
			if (core_ready) st_extra <= 1'b0;
		end
		else if (s_axis_tvalid && core_ready && full_last)
			st_extra <= 1'b1;
	end

	// ---------------------------------------------------------------
	// the core
	// ---------------------------------------------------------------
	wire        core_out_valid;
	wire [63:0] core_out_data;

	SHA3_v2 core (
		.clk(S_AXI_ACLK), .rst_n(core_rst_n),
		.is_valid(core_valid), .in_data(core_data), .in_isLast(core_last),
		.rate_bytes(10'd0), .num_lanes(num_lanes_c), .pad_bytes(pad_c),
		.out_lanes(ol_r), .last_word_bytes(core_lwb),
		.ready(core_ready), .out_valid(core_out_valid), .out_data(core_out_data)
	);

	// ---------------------------------------------------------------
	// output FIFO (256 lanes) -> output stream
	// ---------------------------------------------------------------
	localparam FIFO_AW = 8;
	localparam DEPTH   = (1 << FIFO_AW);

	reg [63:0]        fmem [0:DEPTH-1];
	reg [FIFO_AW-1:0] wptr, rptr;
	reg [FIFO_AW:0]   lvl;
	reg [6:0]         ocnt;
	reg               ovf_r;

	// one-cycle pulse when software writes a 1 to bit 0 of register 2 (STATUS)
	wire ovf_clr = slv_reg_wren && S_AXI_WSTRB[0] && S_AXI_WDATA[0] &&
	               (axi_awaddr[ADDR_LSB+OPT_MEM_ADDR_BITS:ADDR_LSB] == IDX_STATUS);

	wire fifo_empty = (lvl == 0);
	wire full       = (lvl == DEPTH);
	wire push       = core_out_valid && !full;
	wire pop        = m_axis_tvalid && m_axis_tready;

	assign m_axis_tvalid = !fifo_empty;
	assign m_axis_tdata  = fmem[rptr];
	assign m_axis_tkeep  = 8'hFF;
	assign m_axis_tlast  = (ocnt == (ol_r - 7'd1));

	assign status_w = {7'd0, lvl[8:0], 14'd0, !fifo_empty, ovf_r};

	always @(posedge S_AXI_ACLK)
		if (push) fmem[wptr] <= core_out_data;

	always @(posedge S_AXI_ACLK) begin
		if (!core_rst_n) begin
			wptr <= 0; rptr <= 0; lvl <= 0; ocnt <= 7'd0; ovf_r <= 1'b0;
		end
		else begin
			if (push) wptr <= wptr + 1'b1;
			if (pop)  rptr <= rptr + 1'b1;
			case ({push, pop})
				2'b10:   lvl <= lvl + 1'b1;
				2'b01:   lvl <= lvl - 1'b1;
				default: ;
			endcase
			if (pop) ocnt <= m_axis_tlast ? 7'd0 : (ocnt + 7'd1);

			if (core_out_valid && full) ovf_r <= 1'b1;          // sticky overflow
			else if (ovf_clr)           ovf_r <= 1'b0;          // cleared by writing 1 to STATUS[0]
		end
	end

	// User logic ends

	endmodule