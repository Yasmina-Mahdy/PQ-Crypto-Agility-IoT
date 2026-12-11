# Cross-module tests (need crypto_api and, later, the HAL)
set(SODIUM_A ${CMAKE_SOURCE_DIR}/extern/libsodium/src/libsodium/.libs/libsodium.a)
set(SODIUM_INC ${CMAKE_SOURCE_DIR}/extern/libsodium/src/libsodium/include)

foreach(test_name aead aead_len_cap hal_equiv hal_fallback hal_reprobe hal_dispatch hal_probe hal_probe_log hal_timing seq_exhaustion hw_oversize aead_null session_wipe)
    add_executable(test_${test_name} test_${test_name}.c)
    target_link_libraries(test_${test_name} PRIVATE crypto_api hal ${SODIUM_A})
    target_include_directories(test_${test_name} PRIVATE ${SODIUM_INC})
    add_test(NAME test_${test_name} COMMAND test_${test_name})
endforeach()

# Software AES-GCM chooser: OpenSSL fallback forced on (libsodium is the reference). Only when the hal
# library was built with the optional OpenSSL fallback.
if(HAL_HAVE_OPENSSL_FALLBACK)
    add_executable(test_sw_aes_chooser test_sw_aes_chooser.c)
    target_link_libraries(test_sw_aes_chooser PRIVATE hal ${SODIUM_A})
    target_include_directories(test_sw_aes_chooser PRIVATE ${SODIUM_INC})
    add_test(NAME test_sw_aes_chooser COMMAND test_sw_aes_chooser)
endif()

# Unaccelerated software baseline (hal/sw_baseline.c): bit table, this process, start-up refusal, TC14.
# The refusal is shown on x86 PCs by compiling the ARM branch with a fake OpenSSL capability word (child processes).
if(HAL_HAVE_OPENSSL_FALLBACK)
    add_executable(test_sw_baseline test_sw_baseline.c)
    target_link_libraries(test_sw_baseline PRIVATE hal ${SODIUM_A})
    target_include_directories(test_sw_baseline PRIVATE ${SODIUM_INC})
    set(BL_ARGS "")
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|i[3-6]86")
        foreach(w clean:0x1 dirty:0x25 dirty2:0x1d)
            string(REPLACE ":" ";" wl ${w})
            list(GET wl 0 wn)
            list(GET wl 1 wv)
            add_executable(sw_baseline_arm_${wn} sw_baseline_arm_helper.c ${CMAKE_SOURCE_DIR}/hal/sw_baseline.c)
            target_compile_definitions(sw_baseline_arm_${wn} PRIVATE PQ_BASELINE_FORCE_ARM=1 TEST_ARMCAP=${wv})
            target_include_directories(sw_baseline_arm_${wn} PRIVATE ${CMAKE_SOURCE_DIR}/hal)
            target_link_libraries(sw_baseline_arm_${wn} PRIVATE OpenSSL::Crypto)
            list(APPEND BL_ARGS $<TARGET_FILE:sw_baseline_arm_${wn}>)
        endforeach()
    endif()
    add_test(NAME test_sw_baseline COMMAND test_sw_baseline ${BL_ARGS})
endif()

# The chooser initialises libsodium itself (the program below never calls sodium_init)
add_executable(test_sw_aes_noinit test_sw_aes_noinit.c)
target_link_libraries(test_sw_aes_noinit PRIVATE hal ${SODIUM_A})
target_include_directories(test_sw_aes_noinit PRIVATE ${SODIUM_INC})
add_test(NAME test_sw_aes_noinit COMMAND test_sw_aes_noinit)

# Multi-session stress (SW backend, single-threaded skeleton)
add_executable(multi_session_stress multi_session_stress.c)
target_link_libraries(multi_session_stress PRIVATE crypto_api hal ${SODIUM_A})
target_include_directories(multi_session_stress PRIVATE ${SODIUM_INC})
add_test(NAME multi_session_stress COMMAND multi_session_stress)

# Integration tests: end-to-end loopback, multi-thread sessions, failure cases
foreach(test_name e2e_loopback multi_thread failure_cases)
    add_executable(test_${test_name} test_${test_name}.c)
    target_link_libraries(test_${test_name} PRIVATE crypto_api hal ${SODIUM_A})
    target_include_directories(test_${test_name} PRIVATE ${SODIUM_INC} ${CMAKE_CURRENT_SOURCE_DIR})
    add_test(NAME test_${test_name} COMMAND test_${test_name})
endforeach()
find_package(Threads REQUIRED)
# Router send queue (session-management/outbox.h): order, never blocking, pause, broken peer, many producers
add_executable(test_outbox test_outbox.c)
target_include_directories(test_outbox PRIVATE ${CMAKE_SOURCE_DIR} ${SODIUM_INC})
target_link_libraries(test_outbox PRIVATE ${SODIUM_A} Threads::Threads)
add_test(NAME test_outbox COMMAND test_outbox)

# State file values (hal/fpga_state.h), incl. "combined"
add_executable(test_fpga_state test_fpga_state.c)
target_include_directories(test_fpga_state PRIVATE ${CMAKE_SOURCE_DIR}/hal)
add_test(NAME test_fpga_state COMMAND test_fpga_state)

# Gateway FPGA set-up per loader state (hal/fpga_setup.h): single-design unchanged, combined = both engines, mismatch guard, --fpga-swap refusal
add_executable(test_fpga_setup test_fpga_setup.c)
target_compile_definitions(test_fpga_setup PRIVATE SRC_DIR="${CMAKE_SOURCE_DIR}")
target_include_directories(test_fpga_setup PRIVATE ${CMAKE_SOURCE_DIR}/hal)
add_test(NAME test_fpga_setup COMMAND test_fpga_setup)

# The gateway's crypto-path statistics at exit / SIGTERM / SIGINT (hal/hal_stats_print.h), from a fake run through the real HAL
add_executable(test_exit_stats test_exit_stats.c
    ${CMAKE_SOURCE_DIR}/hal/hal.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_dma.c)
target_compile_definitions(test_exit_stats PRIVATE SRC_DIR="${CMAKE_SOURCE_DIR}")
target_include_directories(test_exit_stats PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
target_link_libraries(test_exit_stats PRIVATE ${SODIUM_A} Threads::Threads)
add_test(NAME test_exit_stats COMMAND test_exit_stats)

# FPGA bitstream switching policy and safety (hal/fpga_personality.c) against a fake FPGA
add_executable(test_fpga_personality test_fpga_personality.c ${CMAKE_SOURCE_DIR}/hal/fpga_personality.c)
target_include_directories(test_fpga_personality PRIVATE ${CMAKE_SOURCE_DIR})
target_link_libraries(test_fpga_personality PRIVATE Threads::Threads)
add_test(NAME test_fpga_personality COMMAND test_fpga_personality)

# Board config (hal/board_config.h): presets, runtime selection, 32-bit DMA (no MSB writes), ID check, bad PQ_BOARD
add_executable(test_board_config test_board_config.c
    ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_dma.c)
target_compile_definitions(test_board_config PRIVATE AES_GCM_HW_SIM)
target_include_directories(test_board_config PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
target_link_libraries(test_board_config PRIVATE Threads::Threads)
add_test(NAME test_board_config COMMAND test_board_config)

# Keccak driver (the REAL hal/keccak/keccak_hw.c, no -DKECCAK_SIM) against fake hardware: open("/dev/mem") and mmap are
# replaced inside the test, so no register or device is touched. Board config addresses, refusal for an unset board,
# no *_MSB writes at 32-bit DMA width, env overrides, buffer name. FORTIFY is off so open() is not redirected.
add_executable(test_keccak_board test_keccak_board.c ${CMAKE_SOURCE_DIR}/hal/keccak/keccak_hw.c)
target_compile_options(test_keccak_board PRIVATE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
target_include_directories(test_keccak_board PRIVATE ${CMAKE_SOURCE_DIR}/hal ${CMAKE_SOURCE_DIR}/hal/keccak)
target_link_libraries(test_keccak_board PRIVATE Threads::Threads)
add_test(NAME test_keccak_board COMMAND test_keccak_board)

# Keccak suspend/resume/re-probe never unmap the register window under a job in flight (real driver, fake window;
# hal_keccak.c is #included so the test can read its static state). FORTIFY off so open() is not redirected.
add_executable(test_keccak_suspend test_keccak_suspend.c ${CMAKE_SOURCE_DIR}/hal/keccak/keccak_hw.c ${CMAKE_SOURCE_DIR}/hal/keccak/keccak_sw.c)
target_compile_options(test_keccak_suspend PRIVATE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
target_include_directories(test_keccak_suspend PRIVATE ${CMAKE_SOURCE_DIR}/hal ${CMAKE_SOURCE_DIR}/hal/keccak)
target_link_libraries(test_keccak_suspend PRIVATE Threads::Threads)
add_test(NAME test_keccak_suspend COMMAND test_keccak_suspend)

# Keccak ID / VERSION classify and core soft reset (gating, timeout, recovery order); keccak_hw.c is #included, plain-memory registers + a bus thread
add_executable(test_keccak_sreset test_keccak_sreset.c ${CMAKE_SOURCE_DIR}/hal/keccak/keccak_sw.c)
target_compile_options(test_keccak_sreset PRIVATE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
target_include_directories(test_keccak_sreset PRIVATE ${CMAKE_SOURCE_DIR}/hal ${CMAKE_SOURCE_DIR}/hal/keccak)
target_link_libraries(test_keccak_sreset PRIVATE Threads::Threads)
add_test(NAME test_keccak_sreset COMMAND test_keccak_sreset)

# Keccak cached DMA buffer mode (cache clean/invalidate, memcpy, board default, fallbacks) and the board-config size threshold: the REAL
# keccak_hw.c / hal_keccak.c #included against a fake engine, a fake cache (CPU view vs DRAM) and a fake /sys/class/u-dma-buf tree; hashes
# for every size 0..5000 and all six modes against OpenSSL.
add_executable(test_keccak_dma_cached test_keccak_dma_cached.c ${CMAKE_SOURCE_DIR}/hal/keccak/keccak_sw.c)
target_compile_options(test_keccak_dma_cached PRIVATE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
target_include_directories(test_keccak_dma_cached PRIVATE ${CMAKE_SOURCE_DIR}/hal ${CMAKE_SOURCE_DIR}/hal/keccak)
target_link_libraries(test_keccak_dma_cached PRIVATE OpenSSL::Crypto Threads::Threads)
add_test(NAME test_keccak_dma_cached COMMAND test_keccak_dma_cached)

# Keccak memory poll (result marker instead of DMASR reads), arm ahead, wait default; the real keccak_hw.c / hal_keccak.c #included against a stricter fake
# engine (reset disarms S2MM, armed length must match, short / stuck results) and a fake cache.
add_executable(test_keccak_fastpath test_keccak_fastpath.c ${CMAKE_SOURCE_DIR}/hal/keccak/keccak_sw.c)
target_compile_options(test_keccak_fastpath PRIVATE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
target_include_directories(test_keccak_fastpath PRIVATE ${CMAKE_SOURCE_DIR}/hal ${CMAKE_SOURCE_DIR}/hal/keccak)
target_link_libraries(test_keccak_fastpath PRIVATE OpenSSL::Crypto Threads::Threads)
add_test(NAME test_keccak_fastpath COMMAND test_keccak_fastpath)

# Single-owner lifetime lock (hal/pq_percall.h): defaults per preset, two processes, fork, threads on both engines, old per-call mode against a holder.
# hal.c + the real AES DMA backend (aes_gcm_dma.c #included, fake accelerator) and hal_keccak.c over the Keccak host simulation.
add_executable(test_lifetime_lock test_lifetime_lock.c
    ${CMAKE_SOURCE_DIR}/hal/hal.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c
    ${CMAKE_SOURCE_DIR}/hal/keccak/hal_keccak.c ${CMAKE_SOURCE_DIR}/hal/keccak/keccak_hw.c ${CMAKE_SOURCE_DIR}/hal/keccak/keccak_sw.c)
target_compile_definitions(test_lifetime_lock PRIVATE KECCAK_SIM)
target_include_directories(test_lifetime_lock PRIVATE ${CMAKE_SOURCE_DIR}/hal ${CMAKE_SOURCE_DIR}/hal/keccak ${SODIUM_INC})
target_link_libraries(test_lifetime_lock PRIVATE ${SODIUM_A} OpenSSL::Crypto Threads::Threads)
add_test(NAME test_lifetime_lock COMMAND test_lifetime_lock)

# No register write from a process that does not hold the engine's lock (board finding 2026-11-24: a second process's Keccak open reset the
# DMA under the lifetime-lock holder's job). Real Keccak driver over register windows SHARED by two processes, real AES DMA backend over
# the fake AES engine (fake_aes_dma.h) with the second process's writes counted.
add_library(lbr_aes_dma_sim OBJECT ${CMAKE_SOURCE_DIR}/hal/aes_gcm_dma.c)
target_compile_definitions(lbr_aes_dma_sim PRIVATE AES_GCM_HW_SIM=1)
target_include_directories(lbr_aes_dma_sim PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
add_executable(test_lock_before_reset test_lock_before_reset.c $<TARGET_OBJECTS:lbr_aes_dma_sim>
    ${CMAKE_SOURCE_DIR}/hal/hal.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c ${CMAKE_SOURCE_DIR}/hal/keccak/keccak_sw.c)
target_compile_options(test_lock_before_reset PRIVATE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
target_include_directories(test_lock_before_reset PRIVATE ${CMAKE_SOURCE_DIR}/hal ${CMAKE_SOURCE_DIR}/hal/keccak ${SODIUM_INC})
target_link_libraries(test_lock_before_reset PRIVATE ${SODIUM_A} OpenSSL::Crypto Threads::Threads)
add_test(NAME test_lock_before_reset COMMAND test_lock_before_reset)

# Interrupt-driven DMA completion (hal/dma_irq.h), OFF by default in the HAL. Fake UIO device (socketpair modelling the
# kernel's uio_pdrv_genirq re-arm rule) and fake DMA/engine registers; no board. test_dma_irq: the wait logic alone;
# test_aes_dma_irq: aes_gcm_dma.c in simulation + hal.c failure/re-probe; test_keccak_irq: the real Keccak driver on a
# fake window, plus AES and Keccak waiting at the same time.
add_executable(test_dma_irq test_dma_irq.c)
target_include_directories(test_dma_irq PRIVATE ${CMAKE_SOURCE_DIR}/hal)
target_link_libraries(test_dma_irq PRIVATE Threads::Threads)
add_test(NAME test_dma_irq COMMAND test_dma_irq)

add_executable(test_aes_dma_irq test_aes_dma_irq.c
    ${CMAKE_SOURCE_DIR}/hal/hal.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_dma.c)
target_compile_definitions(test_aes_dma_irq PRIVATE AES_GCM_HW_SIM)
target_include_directories(test_aes_dma_irq PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
target_link_libraries(test_aes_dma_irq PRIVATE ${SODIUM_A} OpenSSL::Crypto Threads::Threads)
add_test(NAME test_aes_dma_irq COMMAND test_aes_dma_irq)

# Poll-window strategies (hal/pollwin.h), the job-time model (hal/poll_model.h), the per-call profile and PQ_DMA_OPT of aes_gcm_dma.c
add_executable(test_pollwin test_pollwin.c
    ${CMAKE_SOURCE_DIR}/hal/hal.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_dma.c)
target_compile_definitions(test_pollwin PRIVATE AES_GCM_HW_SIM)
target_include_directories(test_pollwin PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
target_link_libraries(test_pollwin PRIVATE ${SODIUM_A} OpenSSL::Crypto Threads::Threads)
add_test(NAME test_pollwin COMMAND test_pollwin)

# Per-call overhead (docs/hardware/PERCALL_OVERHEAD.md): counted register accesses per call (old vs new vs single owner), the register shadow, user-space
# cache maintenance with a fake cache and the small-call uncached alias, hal.c's lock. aes_gcm_dma.c and hal.c are #included (statics visible).
add_executable(test_percall_aes test_percall_aes.c
    ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c)
target_compile_definitions(test_percall_aes PRIVATE AES_GCM_HW_SIM)
target_include_directories(test_percall_aes PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
target_link_libraries(test_percall_aes PRIVATE ${SODIUM_A} OpenSSL::Crypto Threads::Threads)
add_test(NAME test_percall_aes COMMAND test_percall_aes)

# Tools of the poll-window work: the model table / strategy simulation (no hardware) and the wake-latency measurement
# (part A, the scheduler half, runs anywhere; B and C need a board). Smoke-tested here so they keep compiling.
add_executable(pollmodel ${CMAKE_SOURCE_DIR}/tools/pollmodel.c)
target_include_directories(pollmodel PRIVATE ${CMAKE_SOURCE_DIR}/hal)
add_test(NAME test_pollmodel_tool COMMAND pollmodel sim --engine aes)
add_executable(wakelat ${CMAKE_SOURCE_DIR}/tools/wakelat.c
    ${CMAKE_SOURCE_DIR}/hal/hal.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_dma.c)
target_include_directories(wakelat PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
target_link_libraries(wakelat PRIVATE ${SODIUM_A} OpenSSL::Crypto Threads::Threads)
add_test(NAME test_wakelat_sched COMMAND wakelat --sched-only --n 100)

# State file "combined" on a non-combined board preset (kr260 / unset / unknown): the shared gate (hal/fpga_state.h) keeps
# BOTH real HALs (hal.c + aes_gcm_*.c, hal_keccak.c + keccak_hw.c) off the hardware, counted with fake open()/mmap();
# combined presets (kr260_combined, pynqz2) attach as before. FORTIFY off so open() is not redirected.
add_executable(test_state_preset_guard test_state_preset_guard.c
    ${CMAKE_SOURCE_DIR}/hal/hal.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_dma.c
    ${CMAKE_SOURCE_DIR}/hal/keccak/hal_keccak.c ${CMAKE_SOURCE_DIR}/hal/keccak/keccak_hw.c ${CMAKE_SOURCE_DIR}/hal/keccak/keccak_sw.c)
target_compile_options(test_state_preset_guard PRIVATE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
target_include_directories(test_state_preset_guard PRIVATE ${CMAKE_SOURCE_DIR} ${CMAKE_SOURCE_DIR}/hal ${CMAKE_SOURCE_DIR}/hal/keccak
    ${CMAKE_SOURCE_DIR}/session-management ${CMAKE_SOURCE_DIR}/Crypto/include ${SODIUM_INC})
target_link_libraries(test_state_preset_guard PRIVATE ${SODIUM_A} Threads::Threads)
add_test(NAME test_state_preset_guard COMMAND test_state_preset_guard)

# AES core ID/VERSION classify, soft reset (gating, timeout, recovery order, next job): aes_gcm_dma.c #included in simulation
add_executable(test_aes_sreset test_aes_sreset.c
    ${CMAKE_SOURCE_DIR}/hal/hal.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c)
target_include_directories(test_aes_sreset PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
target_link_libraries(test_aes_sreset PRIVATE ${SODIUM_A} OpenSSL::Crypto Threads::Threads)
add_test(NAME test_aes_sreset COMMAND test_aes_sreset)

# DMA buffer mode (uncached vs cached; default by board, AES_GCM_DMA_CACHED override), padding and wipe: aes_gcm_dma.c #included in simulation
add_executable(test_dma_cached_mode test_dma_cached_mode.c
    ${CMAKE_SOURCE_DIR}/hal/hal.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c)
target_include_directories(test_dma_cached_mode PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
target_link_libraries(test_dma_cached_mode PRIVATE ${SODIUM_A} OpenSSL::Crypto Threads::Threads)
add_test(NAME test_dma_cached_mode COMMAND test_dma_cached_mode)

# Register-offset bounds check (hal/reg_guard.h): a bad offset never reaches the hardware (the cores repeat their register map across the window)
add_executable(test_reg_bounds test_reg_bounds.c)
target_compile_options(test_reg_bounds PRIVATE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
target_include_directories(test_reg_bounds PRIVATE ${CMAKE_SOURCE_DIR}/hal ${CMAKE_SOURCE_DIR}/hal/keccak ${SODIUM_INC})
target_link_libraries(test_reg_bounds PRIVATE Threads::Threads)
add_test(NAME test_reg_bounds COMMAND test_reg_bounds)
add_executable(test_reg_bounds_keccak test_reg_bounds_keccak.c)
target_compile_options(test_reg_bounds_keccak PRIVATE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
target_include_directories(test_reg_bounds_keccak PRIVATE ${CMAKE_SOURCE_DIR}/hal ${CMAKE_SOURCE_DIR}/hal/keccak)
target_link_libraries(test_reg_bounds_keccak PRIVATE Threads::Threads)
add_test(NAME test_reg_bounds_keccak COMMAND test_reg_bounds_keccak)
add_executable(test_reg_bounds_hw test_reg_bounds_hw.c)
target_include_directories(test_reg_bounds_hw PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
target_link_libraries(test_reg_bounds_hw PRIVATE Threads::Threads)
add_test(NAME test_reg_bounds_hw COMMAND test_reg_bounds_hw)

# Audit F2: every access to the DMA buffer is one aligned 32-bit load/store (hal/dma_buf.h). The AES DMA code is built in
# simulation with access tracing (-DPQ_DMABUF_TRACE) and checked at odd offsets/lengths against libsodium.
add_executable(test_dma_buf test_dma_buf.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_dma.c)
target_compile_definitions(test_dma_buf PRIVATE AES_GCM_HW_SIM PQ_DMABUF_TRACE)
target_include_directories(test_dma_buf PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
target_link_libraries(test_dma_buf PRIVATE ${SODIUM_A} OpenSSL::Crypto Threads::Threads)
add_test(NAME test_dma_buf COMMAND test_dma_buf)

add_executable(test_keccak_irq test_keccak_irq.c ${CMAKE_SOURCE_DIR}/hal/keccak/keccak_hw.c ${CMAKE_SOURCE_DIR}/hal/keccak/keccak_sw.c)
target_compile_options(test_keccak_irq PRIVATE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
target_include_directories(test_keccak_irq PRIVATE ${CMAKE_SOURCE_DIR}/hal ${CMAKE_SOURCE_DIR}/hal/keccak ${SODIUM_INC})
target_link_libraries(test_keccak_irq PRIVATE ${SODIUM_A} OpenSSL::Crypto Threads::Threads)
add_test(NAME test_keccak_irq COMMAND test_keccak_irq)

# Backend error paths against a fake register file (AES_GCM_HW_SIM: no /dev/mem)
add_executable(test_hal_backend_sim test_hal_backend_sim.c
    ${CMAKE_SOURCE_DIR}/hal/hal.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c
    ${CMAKE_SOURCE_DIR}/hal/aes_gcm_dma.c)
target_compile_definitions(test_hal_backend_sim PRIVATE AES_GCM_HW_SIM)
target_include_directories(test_hal_backend_sim PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
target_link_libraries(test_hal_backend_sim PRIVATE ${SODIUM_A} Threads::Threads)
add_test(NAME test_hal_backend_sim COMMAND test_hal_backend_sim)

# Cross-process hardware lock (fake accelerator in shared memory, fork()ed processes; no /dev/mem).
# The _nolock twin compiles hal.c with the flock removed and MUST fail: that proves the test detects interleaving.
foreach(variant "" _nolock)
    add_executable(test_hal_xproc${variant} test_hal_xproc.c
        ${CMAKE_SOURCE_DIR}/hal/hal.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c
        ${CMAKE_SOURCE_DIR}/hal/aes_gcm_dma.c)
    target_include_directories(test_hal_xproc${variant} PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
    target_link_libraries(test_hal_xproc${variant} PRIVATE ${SODIUM_A} Threads::Threads)
    add_test(NAME test_hal_xproc${variant} COMMAND test_hal_xproc${variant})
endforeach()
target_compile_definitions(test_hal_xproc_nolock PRIVATE HAL_NO_XPROC_LOCK)
set_tests_properties(test_hal_xproc_nolock PROPERTIES WILL_FAIL TRUE)

# ---- multi-session: many threads/sessions on the shared accelerators (SW + stand-in HW; no /dev/mem) ----------
# AES-GCM: N = 2, 4, 8, 16 threads, each its own session; checked against libsodium.
add_executable(test_multi_session test_multi_session.c)
target_link_libraries(test_multi_session PRIVATE hal ${SODIUM_A} Threads::Threads)
target_include_directories(test_multi_session PRIVATE ${SODIUM_INC})
add_test(NAME test_multi_session COMMAND test_multi_session)

# Keccak: host simulation (-DKECCAK_SIM keeps the real mutex + flock), checked against OpenSSL's SHA-3/SHAKE.
find_package(OpenSSL REQUIRED)
set(KECCAK_DIR ${CMAKE_SOURCE_DIR}/hal/keccak)
set(KECCAK_SIM_SRCS ${KECCAK_DIR}/hal_keccak.c ${KECCAK_DIR}/keccak_hw.c ${KECCAK_DIR}/keccak_sw.c)
add_executable(test_multi_session_keccak test_multi_session_keccak.c ${KECCAK_SIM_SRCS})
target_compile_definitions(test_multi_session_keccak PRIVATE KECCAK_SIM)
target_include_directories(test_multi_session_keccak PRIVATE ${KECCAK_DIR})
target_link_libraries(test_multi_session_keccak PRIVATE OpenSSL::Crypto Threads::Threads)
add_test(NAME test_multi_session_keccak COMMAND test_multi_session_keccak)

# The same two tests under ThreadSanitizer (any data race fails the test). Skipped when the compiler has no TSan.
include(CheckCSourceCompiles)
set(CMAKE_REQUIRED_FLAGS "-fsanitize=thread")
set(CMAKE_REQUIRED_LIBRARIES "-fsanitize=thread")
check_c_source_compiles("int main(void){return 0;}" HAVE_TSAN)
unset(CMAKE_REQUIRED_FLAGS)
unset(CMAKE_REQUIRED_LIBRARIES)
if(HAVE_TSAN)
    add_executable(test_multi_session_tsan test_multi_session.c
        ${CMAKE_SOURCE_DIR}/hal/hal.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c
        ${CMAKE_SOURCE_DIR}/hal/aes_gcm_dma.c)
    target_include_directories(test_multi_session_tsan PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
    target_compile_options(test_multi_session_tsan PRIVATE -fsanitize=thread -g)
    target_link_options(test_multi_session_tsan PRIVATE -fsanitize=thread)
    target_link_libraries(test_multi_session_tsan PRIVATE ${SODIUM_A} Threads::Threads)
    add_test(NAME test_multi_session_tsan COMMAND test_multi_session_tsan)

    add_executable(test_multi_session_keccak_tsan test_multi_session_keccak.c ${KECCAK_SIM_SRCS})
    target_compile_definitions(test_multi_session_keccak_tsan PRIVATE KECCAK_SIM)
    target_include_directories(test_multi_session_keccak_tsan PRIVATE ${KECCAK_DIR})
    target_compile_options(test_multi_session_keccak_tsan PRIVATE -fsanitize=thread -g)
    target_link_options(test_multi_session_keccak_tsan PRIVATE -fsanitize=thread)
    target_link_libraries(test_multi_session_keccak_tsan PRIVATE OpenSSL::Crypto Threads::Threads)
    add_test(NAME test_multi_session_keccak_tsan COMMAND test_multi_session_keccak_tsan)

    add_executable(test_outbox_tsan test_outbox.c)
    target_include_directories(test_outbox_tsan PRIVATE ${CMAKE_SOURCE_DIR} ${SODIUM_INC})
    target_compile_options(test_outbox_tsan PRIVATE -fsanitize=thread -g)
    target_link_options(test_outbox_tsan PRIVATE -fsanitize=thread)
    target_link_libraries(test_outbox_tsan PRIVATE ${SODIUM_A} Threads::Threads)
    add_test(NAME test_outbox_tsan COMMAND test_outbox_tsan)

    # the interrupt-wait logic and the AES interrupt path under ThreadSanitizer (the Keccak one replaces open/mmap, which
    # TSan itself intercepts, so it is not run under TSan)
    add_executable(test_dma_irq_tsan test_dma_irq.c)
    target_include_directories(test_dma_irq_tsan PRIVATE ${CMAKE_SOURCE_DIR}/hal)
    target_compile_options(test_dma_irq_tsan PRIVATE -fsanitize=thread -g)
    target_link_options(test_dma_irq_tsan PRIVATE -fsanitize=thread)
    target_link_libraries(test_dma_irq_tsan PRIVATE Threads::Threads)
    add_test(NAME test_dma_irq_tsan COMMAND test_dma_irq_tsan)

    add_executable(test_aes_dma_irq_tsan test_aes_dma_irq.c
        ${CMAKE_SOURCE_DIR}/hal/hal.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_dma.c)
    target_compile_definitions(test_aes_dma_irq_tsan PRIVATE AES_GCM_HW_SIM)
    target_include_directories(test_aes_dma_irq_tsan PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
    target_compile_options(test_aes_dma_irq_tsan PRIVATE -fsanitize=thread -g)
    target_link_options(test_aes_dma_irq_tsan PRIVATE -fsanitize=thread)
    target_link_libraries(test_aes_dma_irq_tsan PRIVATE ${SODIUM_A} OpenSSL::Crypto Threads::Threads)
    add_test(NAME test_aes_dma_irq_tsan COMMAND test_aes_dma_irq_tsan)

    add_executable(test_fpga_personality_tsan test_fpga_personality.c ${CMAKE_SOURCE_DIR}/hal/fpga_personality.c)
    target_include_directories(test_fpga_personality_tsan PRIVATE ${CMAKE_SOURCE_DIR})
    target_compile_options(test_fpga_personality_tsan PRIVATE -fsanitize=thread -g)
    target_link_options(test_fpga_personality_tsan PRIVATE -fsanitize=thread)
    target_link_libraries(test_fpga_personality_tsan PRIVATE Threads::Threads)
    add_test(NAME test_fpga_personality_tsan COMMAND test_fpga_personality_tsan)
endif()

# Two expected clocks per board (hal/board_config.h PQ_CLK_*): tools/load_overlay.py (PYNQ import and clock reads injected, no PYNQ)
# and scripts/fpga_swap.sh checkclk. Python only.
find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_test(NAME test_load_overlay COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_load_overlay.py)
    # scripts/fpga_swap.sh end to end against stub xmutil/sysfs/debugfs (no root, no board)
    add_test(NAME test_fpga_swap COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_fpga_swap.py)
    # tools/calibrate_thresholds.py (hardware queue thresholds from a benchmark summary.csv) on synthetic data with known crossovers
    add_test(NAME test_calibrate_thresholds COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_calibrate_thresholds.py)
endif()

# Bounded-wait hardware queue (hal/hw_queue.h): AES through the real hal.c with a stand-in accelerator; Keccak through the real
# hal_keccak.c over the host simulation. Plain and ThreadSanitizer builds (the TSan ones when the compiler has it).
set(HWQ_AES_SRCS ${CMAKE_SOURCE_DIR}/hal/hal.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c
    ${CMAKE_SOURCE_DIR}/hal/aes_gcm_dma.c)
add_executable(test_hw_queue_aes test_hw_queue_aes.c ${HWQ_AES_SRCS})
target_include_directories(test_hw_queue_aes PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
target_link_libraries(test_hw_queue_aes PRIVATE ${SODIUM_A} Threads::Threads)
add_test(NAME test_hw_queue_aes COMMAND test_hw_queue_aes)
add_executable(test_hw_queue_keccak test_hw_queue_keccak.c ${KECCAK_SIM_SRCS})
target_compile_definitions(test_hw_queue_keccak PRIVATE KECCAK_SIM)
target_include_directories(test_hw_queue_keccak PRIVATE ${KECCAK_DIR})
target_link_libraries(test_hw_queue_keccak PRIVATE OpenSSL::Crypto Threads::Threads)
add_test(NAME test_hw_queue_keccak COMMAND test_hw_queue_keccak)
# the asynchronous submit/wait/cancel path behind the same gate (+ lease), mixed sync + async load
add_executable(test_hw_queue_keccak_async test_hw_queue_keccak_async.c ${KECCAK_SIM_SRCS})
target_compile_definitions(test_hw_queue_keccak_async PRIVATE KECCAK_SIM)
target_include_directories(test_hw_queue_keccak_async PRIVATE ${KECCAK_DIR})
target_link_libraries(test_hw_queue_keccak_async PRIVATE OpenSSL::Crypto Threads::Threads)
add_test(NAME test_hw_queue_keccak_async COMMAND test_hw_queue_keccak_async)
if(HAVE_TSAN)
    add_executable(test_hw_queue_aes_tsan test_hw_queue_aes.c ${HWQ_AES_SRCS})
    target_include_directories(test_hw_queue_aes_tsan PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
    target_compile_options(test_hw_queue_aes_tsan PRIVATE -fsanitize=thread -g)
    target_link_options(test_hw_queue_aes_tsan PRIVATE -fsanitize=thread)
    target_link_libraries(test_hw_queue_aes_tsan PRIVATE ${SODIUM_A} Threads::Threads)
    add_test(NAME test_hw_queue_aes_tsan COMMAND test_hw_queue_aes_tsan)
    add_executable(test_hw_queue_keccak_tsan test_hw_queue_keccak.c ${KECCAK_SIM_SRCS})
    target_compile_definitions(test_hw_queue_keccak_tsan PRIVATE KECCAK_SIM)
    target_include_directories(test_hw_queue_keccak_tsan PRIVATE ${KECCAK_DIR})
    target_compile_options(test_hw_queue_keccak_tsan PRIVATE -fsanitize=thread -g)
    target_link_options(test_hw_queue_keccak_tsan PRIVATE -fsanitize=thread)
    target_link_libraries(test_hw_queue_keccak_tsan PRIVATE OpenSSL::Crypto Threads::Threads)
    add_test(NAME test_hw_queue_keccak_tsan COMMAND test_hw_queue_keccak_tsan)
    add_executable(test_hw_queue_keccak_async_tsan test_hw_queue_keccak_async.c ${KECCAK_SIM_SRCS})
    target_compile_definitions(test_hw_queue_keccak_async_tsan PRIVATE KECCAK_SIM)
    target_include_directories(test_hw_queue_keccak_async_tsan PRIVATE ${KECCAK_DIR})
    target_compile_options(test_hw_queue_keccak_async_tsan PRIVATE -fsanitize=thread -g)
    target_link_options(test_hw_queue_keccak_async_tsan PRIVATE -fsanitize=thread)
    target_link_libraries(test_hw_queue_keccak_async_tsan PRIVATE OpenSSL::Crypto Threads::Threads)
    add_test(NAME test_hw_queue_keccak_async_tsan COMMAND test_hw_queue_keccak_async_tsan)
endif()
