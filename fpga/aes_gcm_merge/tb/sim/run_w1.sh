#!/bin/sh
# AES W1 testbench under Vivado xsim. Run from aes_gcm_merge/tb/sim.
set -e
XV=${XILINX_VIVADO:-/c/Xilinx/Vivado/2022.1}/bin
R=../..
$XV/xvlog.bat $R/aes_sbox.v $R/aes_key_mem.v $R/aes_pipe.v $R/gcm_gmul.v $R/gcm_core.v $R/gcm.v \
              $R/gcm_axi_v1_0_S00_AXI.v ../tb_gcm_w1.v
$XV/xelab.bat -debug off -timescale 1ns/1ps tb_gcm_w1 -s tb_gcm_w1_sim
$XV/xsim.bat tb_gcm_w1_sim -runall
