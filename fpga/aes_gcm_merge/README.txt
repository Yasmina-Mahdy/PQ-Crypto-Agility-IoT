AES-256-GCM accelerator RTL, stage 3b (pipelined), Verilog
Source: PQ-aes-hal branch feat/rtl-3b-verif, hw/aes_gcm/rtl_3b (identical to C:\work\pipe\hw\aes_gcm\rtl_3b)
This is the RTL of the KR260 bitstream 8af29de4. Hashes: SHA256SUMS.txt

Top module: gcm_axi_v1_0  (AXI4-Lite slave s00_axi + AXI4-Stream s_axis/m_axis, 128-bit)

AXI wrapper
  gcm_axi_v1_0.v            IP top: AXI-Lite + AXI-Stream ports
  gcm_axi_v1_0_S00_AXI.v    register file, command sequencer, stream path (FIFOs, credits); instantiates gcm
AES-GCM core (pipelined)
  gcm.v                     GCM block top: inner register interface, core + key memory
  gcm_core.v                GCM control: CTR pipeline feed, GHASH, tag; 1 block (16 B) per clock
  aes_pipe.v                fully unrolled AES-256 pipeline, 15-cycle latency, 1 block per clock
  aes_key_mem.v             key memory and round-key generator
  aes_sbox.v                AES S-box
  gcm_gmul.v                single-cycle GF(2^128) multiplier for GHASH

Add all 8 .v files to the project; set gcm_axi_v1_0 as top (or package it as IP).
No vendor primitives; the KR260 build was Vivado 2022.1 at 100 MHz.
