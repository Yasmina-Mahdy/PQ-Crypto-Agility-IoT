
module Permute(
    input clk,
    input rst_n,
    input start,              
    input [63:0] state_in_0,
    input [63:0] state_in_1,
    input [63:0] state_in_2,
    input [63:0] state_in_3,
    input [63:0] state_in_4,
    input [63:0] state_in_5,
    input [63:0] state_in_6,
    input [63:0] state_in_7,
    input [63:0] state_in_8,
    input [63:0] state_in_9,
    input [63:0] state_in_10,
    input [63:0] state_in_11,
    input [63:0] state_in_12,
    input [63:0] state_in_13,
    input [63:0] state_in_14,
    input [63:0] state_in_15,
    input [63:0] state_in_16,
    input [63:0] state_in_17,
    input [63:0] state_in_18,
    input [63:0] state_in_19,
    input [63:0] state_in_20,
    input [63:0] state_in_21,
    input [63:0] state_in_22,
    input [63:0] state_in_23,
    input [63:0] state_in_24,

    output reg [63:0] state_out_0,
    output reg [63:0] state_out_1,
    output reg [63:0] state_out_2,
    output reg [63:0] state_out_3,
    output reg [63:0] state_out_4,
    output reg [63:0] state_out_5,
    output reg [63:0] state_out_6,
    output reg [63:0] state_out_7,
    output reg [63:0] state_out_8,
    output reg [63:0] state_out_9,
    output reg [63:0] state_out_10,
    output reg [63:0] state_out_11,
    output reg [63:0] state_out_12,
    output reg [63:0] state_out_13,
    output reg [63:0] state_out_14,
    output reg [63:0] state_out_15,
    output reg [63:0] state_out_16,
    output reg [63:0] state_out_17,
    output reg [63:0] state_out_18,
    output reg [63:0] state_out_19,
    output reg [63:0] state_out_20,
    output reg [63:0] state_out_21,
    output reg [63:0] state_out_22,
    output reg [63:0] state_out_23,
    output reg [63:0] state_out_24,
    output reg done           
);
//theta
wire [63:0] theta_out_data [0:24];

//rhopi
wire [63:0] rhopi_out_data [0:24];

//chi
wire [63:0] chi_out_data [0:24];

wire [63:0] iota_out_data;
reg [63:0] internal_state [0:24];

reg [4:0] counter;
integer i;

Theta u_Theta
(
//input
 .in_data_0(internal_state[0]),
 .in_data_1(internal_state[1]),
 .in_data_2(internal_state[2]),
 .in_data_3(internal_state[3]),
 .in_data_4(internal_state[4]),
 .in_data_5(internal_state[5]),
 .in_data_6(internal_state[6]),
 .in_data_7(internal_state[7]),
 .in_data_8(internal_state[8]),
 .in_data_9(internal_state[9]),
 .in_data_10(internal_state[10]),
 .in_data_11(internal_state[11]),
 .in_data_12(internal_state[12]),
 .in_data_13(internal_state[13]),
 .in_data_14(internal_state[14]),
 .in_data_15(internal_state[15]),
 .in_data_16(internal_state[16]),
 .in_data_17(internal_state[17]),
 .in_data_18(internal_state[18]),
 .in_data_19(internal_state[19]),
 .in_data_20(internal_state[20]),
 .in_data_21(internal_state[21]),
 .in_data_22(internal_state[22]),
 .in_data_23(internal_state[23]),
 .in_data_24(internal_state[24]),
 //output
 .out_data_0(theta_out_data[0]),
 .out_data_1(theta_out_data[1]),
 .out_data_2(theta_out_data[2]),
 .out_data_3(theta_out_data[3]),
 .out_data_4(theta_out_data[4]),
 .out_data_5(theta_out_data[5]),
 .out_data_6(theta_out_data[6]),
 .out_data_7(theta_out_data[7]),
 .out_data_8(theta_out_data[8]),
 .out_data_9(theta_out_data[9]),
 .out_data_10(theta_out_data[10]),
 .out_data_11(theta_out_data[11]),
 .out_data_12(theta_out_data[12]),
 .out_data_13(theta_out_data[13]),
 .out_data_14(theta_out_data[14]),
 .out_data_15(theta_out_data[15]),
 .out_data_16(theta_out_data[16]),
 .out_data_17(theta_out_data[17]),
 .out_data_18(theta_out_data[18]),
 .out_data_19(theta_out_data[19]),
 .out_data_20(theta_out_data[20]),
 .out_data_21(theta_out_data[21]),
 .out_data_22(theta_out_data[22]),
 .out_data_23(theta_out_data[23]),
 .out_data_24(theta_out_data[24])
);

RhoPi u_RhoPi
(
//input
 .in_data_0(theta_out_data[0]),
 .in_data_1(theta_out_data[1]),
 .in_data_2(theta_out_data[2]),
 .in_data_3(theta_out_data[3]),
 .in_data_4(theta_out_data[4]),
 .in_data_5(theta_out_data[5]),
 .in_data_6(theta_out_data[6]),
 .in_data_7(theta_out_data[7]),
 .in_data_8(theta_out_data[8]),
 .in_data_9(theta_out_data[9]),
 .in_data_10(theta_out_data[10]),
 .in_data_11(theta_out_data[11]),
 .in_data_12(theta_out_data[12]),
 .in_data_13(theta_out_data[13]),
 .in_data_14(theta_out_data[14]),
 .in_data_15(theta_out_data[15]),
 .in_data_16(theta_out_data[16]),
 .in_data_17(theta_out_data[17]),
 .in_data_18(theta_out_data[18]),
 .in_data_19(theta_out_data[19]),
 .in_data_20(theta_out_data[20]),
 .in_data_21(theta_out_data[21]),
 .in_data_22(theta_out_data[22]),
 .in_data_23(theta_out_data[23]),
 .in_data_24(theta_out_data[24]),
 //output
 .out_data_0(rhopi_out_data[0]),
 .out_data_1(rhopi_out_data[1]),
 .out_data_2(rhopi_out_data[2]),
 .out_data_3(rhopi_out_data[3]),
 .out_data_4(rhopi_out_data[4]),
 .out_data_5(rhopi_out_data[5]),
 .out_data_6(rhopi_out_data[6]),
 .out_data_7(rhopi_out_data[7]),
 .out_data_8(rhopi_out_data[8]),
 .out_data_9(rhopi_out_data[9]),
 .out_data_10(rhopi_out_data[10]),
 .out_data_11(rhopi_out_data[11]),
 .out_data_12(rhopi_out_data[12]),
 .out_data_13(rhopi_out_data[13]),
 .out_data_14(rhopi_out_data[14]),
 .out_data_15(rhopi_out_data[15]),
 .out_data_16(rhopi_out_data[16]),
 .out_data_17(rhopi_out_data[17]),
 .out_data_18(rhopi_out_data[18]),
 .out_data_19(rhopi_out_data[19]),
 .out_data_20(rhopi_out_data[20]),
 .out_data_21(rhopi_out_data[21]),
 .out_data_22(rhopi_out_data[22]),
 .out_data_23(rhopi_out_data[23]),
 .out_data_24(rhopi_out_data[24])
);

Chi u_Chi
(
//input
 .in_data_0(rhopi_out_data[0]),
 .in_data_1(rhopi_out_data[1]),
 .in_data_2(rhopi_out_data[2]),
 .in_data_3(rhopi_out_data[3]),
 .in_data_4(rhopi_out_data[4]),
 .in_data_5(rhopi_out_data[5]),
 .in_data_6(rhopi_out_data[6]),
 .in_data_7(rhopi_out_data[7]),
 .in_data_8(rhopi_out_data[8]),
 .in_data_9(rhopi_out_data[9]),
 .in_data_10(rhopi_out_data[10]),
 .in_data_11(rhopi_out_data[11]),
 .in_data_12(rhopi_out_data[12]),
 .in_data_13(rhopi_out_data[13]),
 .in_data_14(rhopi_out_data[14]),
 .in_data_15(rhopi_out_data[15]),
 .in_data_16(rhopi_out_data[16]),
 .in_data_17(rhopi_out_data[17]),
 .in_data_18(rhopi_out_data[18]),
 .in_data_19(rhopi_out_data[19]),
 .in_data_20(rhopi_out_data[20]),
 .in_data_21(rhopi_out_data[21]),
 .in_data_22(rhopi_out_data[22]),
 .in_data_23(rhopi_out_data[23]),
 .in_data_24(rhopi_out_data[24]),
 //output
 .out_data_0(chi_out_data[0]),
 .out_data_1(chi_out_data[1]),
 .out_data_2(chi_out_data[2]),
 .out_data_3(chi_out_data[3]),
 .out_data_4(chi_out_data[4]),
 .out_data_5(chi_out_data[5]),
 .out_data_6(chi_out_data[6]),
 .out_data_7(chi_out_data[7]),
 .out_data_8(chi_out_data[8]),
 .out_data_9(chi_out_data[9]),
 .out_data_10(chi_out_data[10]),
 .out_data_11(chi_out_data[11]),
 .out_data_12(chi_out_data[12]),
 .out_data_13(chi_out_data[13]),
 .out_data_14(chi_out_data[14]),
 .out_data_15(chi_out_data[15]),
 .out_data_16(chi_out_data[16]),
 .out_data_17(chi_out_data[17]),
 .out_data_18(chi_out_data[18]),
 .out_data_19(chi_out_data[19]),
 .out_data_20(chi_out_data[20]),
 .out_data_21(chi_out_data[21]),
 .out_data_22(chi_out_data[22]),
 .out_data_23(chi_out_data[23]),
 .out_data_24(chi_out_data[24])
);

Iota u_Iota
(
 .clk(clk),
 .in_data(chi_out_data[0]),
 .in_round(counter),
 .out_data(iota_out_data)

);

always@(posedge clk) begin
    if(!rst_n) begin
        done <= 0;
        counter <= 0;
        state_out_0  <= 0;
        state_out_1  <= 0;
        state_out_2  <= 0;
        state_out_3  <= 0;
        state_out_4  <= 0;
        state_out_5  <= 0;
        state_out_6  <= 0;
        state_out_7  <= 0;
        state_out_8  <= 0;
        state_out_9  <= 0;
        state_out_10 <= 0;
        state_out_11 <= 0;
        state_out_12 <= 0;
        state_out_13 <= 0;
        state_out_14 <= 0;
        state_out_15 <= 0;
        state_out_16 <= 0;
        state_out_17 <= 0;
        state_out_18 <= 0;
        state_out_19 <= 0;
        state_out_20 <= 0;
        state_out_21 <= 0;
        state_out_22 <= 0;
        state_out_23 <= 0;
        state_out_24 <= 0;
        for(i=0; i<25; i=i+1)
            internal_state[i] <= 0;
    end
    else if(start) begin
        done <= 0;
        internal_state[0] <= state_in_0;
        internal_state[1] <= state_in_1;
        internal_state[2] <= state_in_2;
        internal_state[3] <= state_in_3;
        internal_state[4] <= state_in_4;
        internal_state[5] <= state_in_5;
        internal_state[6] <= state_in_6;
        internal_state[7] <= state_in_7;
        internal_state[8] <= state_in_8;
        internal_state[9] <= state_in_9;
        internal_state[10] <= state_in_10;
        internal_state[11] <= state_in_11;
        internal_state[12] <= state_in_12;
        internal_state[13] <= state_in_13;
        internal_state[14] <= state_in_14;
        internal_state[15] <= state_in_15;
        internal_state[16] <= state_in_16;
        internal_state[17] <= state_in_17;
        internal_state[18] <= state_in_18;
        internal_state[19] <= state_in_19;
        internal_state[20] <= state_in_20;
        internal_state[21] <= state_in_21;
        internal_state[22] <= state_in_22;
        internal_state[23] <= state_in_23;
        internal_state[24] <= state_in_24;
        counter <= 0;

    end
    else if(counter < 24) begin
        internal_state[0] <= iota_out_data;
        for(i=1; i<25; i = i+1) 
            internal_state[i] <= chi_out_data[i];
        counter <= counter + 1;
    end
    else begin
        state_out_0 <= internal_state[0];
        state_out_1 <= internal_state[1];
        state_out_2 <= internal_state[2];
        state_out_3 <= internal_state[3];
        state_out_4 <= internal_state[4];
        state_out_5 <= internal_state[5];
        state_out_6 <= internal_state[6];
        state_out_7 <= internal_state[7];
        state_out_8 <= internal_state[8];
        state_out_9 <= internal_state[9];
        state_out_10 <= internal_state[10];
        state_out_11 <= internal_state[11];
        state_out_12 <= internal_state[12];
        state_out_13 <= internal_state[13];
        state_out_14 <= internal_state[14];
        state_out_15 <= internal_state[15];
        state_out_16 <= internal_state[16];
        state_out_17 <= internal_state[17];
        state_out_18 <= internal_state[18];
        state_out_19 <= internal_state[19];
        state_out_20 <= internal_state[20];
        state_out_21 <= internal_state[21];
        state_out_22 <= internal_state[22];
        state_out_23 <= internal_state[23];
        state_out_24 <= internal_state[24];
        done <= 1;
    end
   
end


endmodule