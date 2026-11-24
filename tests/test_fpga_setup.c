/**
 * test_fpga_setup.c - hal/fpga_setup.h: what the gateway's FPGA set-up does for each loader state (no gateway, no board).
 *   (a) aes / keccak / none / no file: the plan equals the OLD rt_fpga_setup decisions (reference copy below), over the full grid
 *   (b) combined on a combined board: both engines on hardware, no Keccak suspend, no switcher
 *   (c) the steps run through callbacks: AES attach failing leaves Keccak on hardware (independent engines)
 *   (d) combined on a non-combined board (single-design kr260, pc = unset PQ_BOARD, unknown board): both in software + message
 *   (e) --fpga-swap refused on a combined state or a combined board, unchanged on single-design
 *   (f) gateway.c and bench_fpga_swap.c really use it; both gateway modes guard the set-up with rt_fpga_needed()
 *   (g) AES-GCM hardware or software (fpga_aes_choose): every state file x preset x --aes-hw/--aes-sw/neither gives the right
 *       backend and the right start-up line (fpga_aes_line); the same through a real state file and PQ_BOARD; gateway.c wiring
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "fpga_state.h"
#include "fpga_setup.h"

static int tests_run, tests_passed;
#define CHECK(label, expr) do { tests_run++; if (expr) { tests_passed++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

/* The decisions of the old rt_fpga_setup, copied verbatim (gateway.c before task 7), as the reference. */
typedef struct { int initial, warn, hwb, attach, detach, suspend, start; } legacy_t;
static legacy_t legacy(int st_aes, int st_kec, int fpga_swap, int g_aes_hw, const char *loaded_opt) {
    legacy_t r = {0};
    fpga_design_t initial = st_aes == 1 ? FPGA_AES : st_kec == 1 ? FPGA_KECCAK : FPGA_NONE;
    if (st_aes < 0 && loaded_opt) initial = !strcmp(loaded_opt, "keccak") ? FPGA_KECCAK : !strcmp(loaded_opt, "aes") ? FPGA_AES : FPGA_NONE;
    r.warn = st_aes < 0 && !loaded_opt && (g_aes_hw || fpga_swap);
    r.hwb = g_aes_hw;
    if (initial == FPGA_AES && g_aes_hw) r.attach = 1;
    else if (g_aes_hw) r.detach = 1;
    if (initial != FPGA_KECCAK && (fpga_swap || initial == FPGA_AES)) r.suspend = 1;
    r.start = fpga_swap; r.initial = initial;
    return r;
}

/* callbacks that record what was called */
static char calls[64]; static int aes_rc;
static void c_hwb(void) { strcat(calls, "B"); }
static int  c_attach(void) { strcat(calls, "A"); return aes_rc; }
static void c_detach(void) { strcat(calls, "D"); }
static int  c_suspend(void) { strcat(calls, "S"); return 0; }
static void c_ksw(void) { strcat(calls, "W"); }
static const fpga_setup_ops_t OPS = { c_hwb, c_attach, c_detach, c_suspend, c_ksw };

static void put_combined(const char *path) { FILE *f = fopen(path, "w"); fputs("combined\n", f); fclose(f); }
static int has_text(const char *path, const char *needle) {
    FILE *f = fopen(path, "r"); if (!f) return 0;
    static char buf[1 << 22]; size_t n = fread(buf, 1, sizeof buf - 1, f); buf[n] = 0; fclose(f);
    return strstr(buf, needle) != NULL;
}
/* Calls of rt_fpga_setup() in gateway.c (the definition is not a call), and how many of them are guarded by
 * rt_fpga_needed(fpga_swap) on the same line or on one of the two non-blank lines before it. Every mode (router,
 * single peer) must use that guard, so a combined state without --aes-hw still reaches the board-mismatch check
 * before hal_keccak_init. */
static void count_setup_calls(const char *path, int *calls, int *guarded) {
    *calls = *guarded = 0;
    FILE *f = fopen(path, "r"); if (!f) return;
    static char line[4096], prev1[4096], prev2[4096];
    prev1[0] = prev2[0] = 0;
    while (fgets(line, sizeof line, f)) {
        if (strstr(line, "rt_fpga_setup(") && !strstr(line, "static int rt_fpga_setup(")) {
            (*calls)++;
            /* guarded: by rt_fpga_needed(fpga_swap) itself, or by setup_ran (= rt_fpga_needed(fpga_swap), checked in [f]) */
            if (strstr(line, "rt_fpga_needed(fpga_swap)") || strstr(prev1, "if (rt_fpga_needed(fpga_swap))") ||
                strstr(prev2, "if (rt_fpga_needed(fpga_swap))") || strstr(line, "if (setup_ran &&") ||
                strstr(prev1, "if (setup_ran)") || strstr(prev2, "if (setup_ran)")) (*guarded)++;
        }
        if (strspn(line, " \t\r\n") != strlen(line)) { memcpy(prev2, prev1, sizeof prev2); memcpy(prev1, line, sizeof prev1); }
    }
    fclose(f);
}

int main(void) {
    printf("=== test_fpga_setup ===\n");
    const pq_board_t *kr = &PQ_BOARD_KR260, *kc = &PQ_BOARD_KR260_COMBINED, *z2 = &PQ_BOARD_PYNQZ2;
    const char *loaded[] = { NULL, "aes", "keccak", "bogus" };

    printf("\n[a] aes / keccak / none / no file: identical to the old decisions (full grid)\n");
    {
        int bad = 0, n = 0;
        /* state: st_aes/st_kec as fpga_state_is would give for "aes", "keccak", "none", no file; st_comb 0 or -1 (never "combined") */
        int states[4][3] = { {1, 0, 0}, {0, 1, 0}, {0, 0, 0}, {-1, -1, -1} };
        const pq_board_t *boards[] = { kr, NULL };            /* single-design kr260 (also pc) and an unknown board */
        for (int s = 0; s < 4; s++) for (int sw = 0; sw < 2; sw++) for (int ah = 0; ah < 2; ah++) for (int l = 0; l < 4; l++) for (int b = 0; b < 2; b++) {
            fpga_setup_in_t in = { states[s][0], states[s][1], states[s][2], boards[b], sw, ah, loaded[l] };
            fpga_setup_plan_t p; fpga_setup_plan(&in, &p);
            legacy_t r = legacy(in.st_aes, in.st_kec, sw, ah, loaded[l]);
            n++;
            if (p.refuse || p.combined || p.mismatch || p.keccak_sw || p.msg[0] || (int)p.initial != r.initial || p.warn_no_record != r.warn || p.hw_backend != r.hwb ||
                p.attach_aes != r.attach || p.detach_aes != r.detach || p.suspend_keccak != r.suspend || p.start_switcher != r.start) bad++;
        }
        char lab[120]; snprintf(lab, sizeof lab, "%d combinations (4 states x swap x aes-hw x 4 --fpga-loaded x 2 boards): plan == old code, none differ", n);
        CHECK(lab, bad == 0);
        /* a combined BOARD without --fpga-swap and a non-combined state is the old behaviour too */
        int bad2 = 0;
        for (int s = 0; s < 4; s++) for (int ah = 0; ah < 2; ah++) {
            fpga_setup_in_t in = { states[s][0], states[s][1], states[s][2], z2, 0, ah, NULL };
            fpga_setup_plan_t p; fpga_setup_plan(&in, &p); legacy_t r = legacy(in.st_aes, in.st_kec, 0, ah, NULL);
            if (p.refuse || p.combined || p.mismatch || p.attach_aes != r.attach || p.detach_aes != r.detach || p.suspend_keccak != r.suspend || p.start_switcher) bad2++;
        }
        CHECK("pynqz2 preset + state aes/keccak/none/no file without --fpga-swap: old behaviour", bad2 == 0);
        fpga_setup_in_t ina = { 1, 0, 0, kr, 1, 1, NULL }; fpga_setup_plan_t pa; fpga_setup_plan(&ina, &pa);
        CHECK("spot check: state aes, --aes-hw --fpga-swap: attach AES, suspend Keccak, start the switcher", pa.attach_aes && pa.suspend_keccak && pa.start_switcher && pa.initial == FPGA_AES && !pa.refuse);
        fpga_setup_in_t ink = { 0, 1, 0, kr, 1, 1, NULL }; fpga_setup_plan_t pk; fpga_setup_plan(&ink, &pk);
        CHECK("spot check: state keccak, --aes-hw --fpga-swap: detach AES, keep Keccak, start the switcher", pk.detach_aes && !pk.suspend_keccak && pk.start_switcher && pk.initial == FPGA_KECCAK);
    }

    printf("\n[b] combined state on a combined board: both engines on hardware, nothing suspended, no switcher\n");
    const pq_board_t *combined_boards[] = { kc, z2 };
    for (int b = 0; b < 2; b++) {
        char lab[160];
        fpga_setup_in_t in = { 1, 1, 1, combined_boards[b], 0, 1, NULL };       /* fpga_state_is("aes")/("keccak") are both 1 for "combined" */
        fpga_setup_plan_t p; fpga_setup_plan(&in, &p);
        snprintf(lab, sizeof lab, "%s, --aes-hw: AES attached, Keccak NOT suspended, no switcher, no refusal", combined_boards[b]->name);
        CHECK(lab, p.combined && !p.mismatch && !p.refuse && p.attach_aes && !p.detach_aes && !p.suspend_keccak && !p.keccak_sw && !p.start_switcher);
        snprintf(lab, sizeof lab, "  ...%s: the message says both engines are on the hardware", combined_boards[b]->name);
        CHECK(lab, strstr(p.msg, "both on the hardware") && strstr(p.msg, combined_boards[b]->name));
        fpga_setup_in_t in2 = { 1, 1, 1, combined_boards[b], 0, 0, NULL };      /* no --aes-hw: only the guard / notice runs */
        fpga_setup_plan(&in2, &p);
        CHECK("  ...without --aes-hw: nothing attached, nothing suspended, still no switcher", p.combined && !p.attach_aes && !p.detach_aes && !p.suspend_keccak && !p.start_switcher);
    }
    {
        fpga_setup_in_t in = { 1, 1, 1, kc, 0, 1, NULL }; fpga_setup_plan_t p; fpga_setup_plan(&in, &p);
        calls[0] = 0; aes_rc = 0; int failed = fpga_setup_apply(&p, &OPS);
        CHECK("apply (combined): hardware backend set, AES attached; Keccak suspend never called", failed == 0 && !strcmp(calls, "BA"));
    }

    printf("\n[c] each engine on its own: AES failing to attach leaves Keccak on hardware\n");
    {
        fpga_setup_in_t in = { 1, 1, 1, z2, 0, 1, NULL }; fpga_setup_plan_t p; fpga_setup_plan(&in, &p);
        calls[0] = 0; aes_rc = -1; int failed = fpga_setup_apply(&p, &OPS);
        CHECK("AES attach fails (rc -1): reported (bit 1), Keccak is still not suspended and not forced to software", failed == 1 && !strstr(calls, "S") && !strstr(calls, "W") && p.combined);
        CHECK("  ...and the AES step did not detach/suspend anything else (AES then serves in software through the HAL)", !strcmp(calls, "BA"));
        aes_rc = 0;
        CHECK("the Keccak side attaches in hal_keccak_init, which is not told anything by the AES result: the plan never touches it in combined mode", !p.suspend_keccak && !p.keccak_sw);
    }

    printf("\n[d] combined state on a board that is not combined: software for both, with a message\n");
    {
        const pq_board_t *mis[] = { kr, NULL }; const char *nm[] = { "kr260 (single design; also what pc / unset PQ_BOARD gives)", "unknown board" };
        for (int b = 0; b < 2; b++) for (int ah = 0; ah < 2; ah++) {
            char lab[200];
            fpga_setup_in_t in = { 1, 1, 1, mis[b], 0, ah, NULL }; fpga_setup_plan_t p; fpga_setup_plan(&in, &p);
            snprintf(lab, sizeof lab, "%s, aes-hw %d: mismatch, no AES attach, Keccak suspended AND forced to software, no switcher", nm[b], ah);
            CHECK(lab, p.mismatch && !p.combined && !p.attach_aes && p.detach_aes == ah && p.suspend_keccak && p.keccak_sw && !p.start_switcher && !p.refuse);
            CHECK("  ...message names the preset problem and the fix (PQ_BOARD=kr260_combined / pynqz2)", strstr(p.msg, "combined") && strstr(p.msg, "SOFTWARE") && strstr(p.msg, "PQ_BOARD=kr260_combined") && strstr(p.msg, "PQ_BOARD=pynqz2"));
            calls[0] = 0; aes_rc = 0; fpga_setup_apply(&p, &OPS);
            CHECK("  ...apply: AES detached (if requested), Keccak forced to software BEFORE hal_keccak_init, then suspended; AES never attached",
                  !strchr(calls, 'A') && !strcmp(calls, ah ? "BDWS" : "WS"));
        }
    }

    printf("\n[e] --fpga-swap: refused on a combined state or a combined board, unchanged on single-design\n");
    {
        char why[500];
        fpga_setup_in_t a = { 1, 1, 1, kc, 1, 1, NULL }; fpga_setup_plan_t p; fpga_setup_plan(&a, &p);
        CHECK("state combined + kr260_combined + --fpga-swap: refused, nothing planned", p.refuse && !p.attach_aes && !p.suspend_keccak && !p.start_switcher && !p.combined);
        CHECK("  ...message: says why, that nothing changed, and what to do", strstr(p.msg, "refused") && strstr(p.msg, "Nothing was changed") && strstr(p.msg, "single-design") && strstr(p.msg, "without --fpga-swap"));
        fpga_setup_in_t a2 = { 1, 1, 1, kr, 1, 1, NULL }; fpga_setup_plan(&a2, &p);
        CHECK("state combined on a non-combined board + --fpga-swap: refused too", p.refuse);
        fpga_setup_in_t b = { 1, 0, 0, z2, 1, 1, NULL }; fpga_setup_plan(&b, &p);
        CHECK("pynqz2 (combined preset) with state aes + --fpga-swap: refused (the swap script would load the single-design app)", p.refuse && strstr(p.msg, "board preset"));
        fpga_setup_in_t b2 = { -1, -1, -1, kc, 1, 0, NULL }; fpga_setup_plan(&b2, &p);
        CHECK("kr260_combined with no state file + --fpga-swap: refused", p.refuse);
        fpga_setup_in_t c = { 1, 0, 0, kr, 1, 1, NULL }; fpga_setup_plan(&c, &p);
        CHECK("single-design: state aes, kr260, --fpga-swap: NOT refused, switcher starts (unchanged)", !p.refuse && p.start_switcher && p.attach_aes && p.suspend_keccak);
        fpga_setup_in_t d = { 0, 1, 0, kr, 1, 1, NULL }; fpga_setup_plan(&d, &p);
        CHECK("single-design: state keccak, kr260, --fpga-swap: NOT refused", !p.refuse && p.start_switcher);
        fpga_setup_in_t e = { 1, 1, 1, kc, 0, 1, NULL }; fpga_setup_plan(&e, &p);
        CHECK("combined without --fpga-swap: not a refusal", !p.refuse && p.combined);
        CHECK("fpga_swap_refusal (bench_fpga_swap.c uses it): combined state or combined board refuse, single design does not",
              fpga_swap_refusal(1, kr, why, sizeof why) == 1 && fpga_swap_refusal(0, z2, why, sizeof why) == 1 && fpga_swap_refusal(-1, kc, why, sizeof why) == 1 &&
              fpga_swap_refusal(0, kr, why, sizeof why) == 0 && fpga_swap_refusal(-1, kr, why, sizeof why) == 0 && fpga_swap_refusal(-1, NULL, why, sizeof why) == 0);
    }

    printf("\n[f] fpga_state_is_combined, and that the gateway and the bench use the plan\n");
    {
        char path[] = "/tmp/pq_setup_testXXXXXX"; int fd = mkstemp(path); close(fd); setenv("PQ_FPGA_STATE_FILE", path, 1);
        const char *txt[] = { "combined\n", "aes\n", "keccak\n", "none\n", "combinedx\n" }; int want[] = { 1, 0, 0, 0, 0 };
        int ok = 1;
        for (int i = 0; i < 5; i++) { FILE *f = fopen(path, "w"); fputs(txt[i], f); fclose(f); if (fpga_state_is_combined() != want[i]) ok = 0; }
        CHECK("fpga_state_is_combined: only the exact text \"combined\" is 1", ok);
        unlink(path);
        CHECK("  ...no file: -1", fpga_state_is_combined() == -1);
        setenv("PQ_BOARD", "kr260_combined", 1); pq_board_reset();
        CHECK("fpga_state_is for combined on a combined preset: aes and keccak both 1", (put_combined(path), fpga_state_is("aes") == 1 && fpga_state_is("keccak") == 1));
        setenv("PQ_BOARD", "kr260", 1); pq_board_reset();
        CHECK("  ...on the single-design kr260 preset: both 0 (the HALs stay off the hardware)", fpga_state_is("aes") == 0 && fpga_state_is("keccak") == 0);
        unsetenv("PQ_BOARD"); pq_board_reset();
        unlink(path);
#ifdef SRC_DIR
        CHECK("gateway.c calls fpga_setup_plan and applies it (the old inline decisions are gone)", has_text(SRC_DIR "/gateway.c", "fpga_setup_plan(&in, &pl)") && has_text(SRC_DIR "/gateway.c", "fpga_setup_apply(&pl, &ops_s)") &&
              !has_text(SRC_DIR "/gateway.c", "if (initial != FPGA_KECCAK && (fpga_swap || initial == FPGA_AES) && gw_suspend_keccak() != 0)"));
        CHECK("  ...the set-up also runs for a combined state without --aes-hw (the guard must see it before hal_keccak_init)", has_text(SRC_DIR "/gateway.c", "fpga_state_is_combined() == 1"));
        {
            int calls, guarded;
            count_setup_calls(SRC_DIR "/gateway.c", &calls, &guarded);
            printf("  (gateway.c: %d call(s) of rt_fpga_setup, %d guarded by rt_fpga_needed)\n", calls, guarded);
            CHECK("  ...in BOTH modes: every rt_fpga_setup() call (router and single peer) is guarded by rt_fpga_needed(fpga_swap)", calls >= 2 && guarded == calls);
            FILE *f = fopen(SRC_DIR "/gateway.c", "r"); static char g[1 << 22]; size_t n = f ? fread(g, 1, sizeof g - 1, f) : 0; if (f) fclose(f); g[n] = 0;
            int sr = 0; for (const char *q = g; (q = strstr(q, "int setup_ran = rt_fpga_needed(fpga_swap);")); q++) sr++;
            CHECK("  ...setup_ran is rt_fpga_needed(fpga_swap) in both modes", sr == 2);
        }
        CHECK("bench_fpga_swap.c refuses on a combined state / board", has_text(SRC_DIR "/tools/bench_fpga_swap.c", "fpga_swap_refusal(fpga_state_is_combined(), pq_board_get()"));
#endif
    }


    printf("\n[g] AES-GCM backend: state file x preset x flag -> hardware or software, and the start-up line\n");
    {
        const pq_board_t *bs[] = { kc, z2, kr, NULL };
        const char *bn[] = { "kr260_combined", "pynqz2", "kr260", "(unknown)" };
        int sts[] = { 1, 0, -1 };                     /* combined, another design ("aes"/"keccak"/"none"), no state file */
        int flags[] = { 0, 1, -1 };                   /* neither, --aes-hw, --aes-sw */
        int bad = 0, n = 0;
        char line[400], lab[600];
        for (int si = 0; si < 3; si++) for (int b = 0; b < 4; b++) for (int fi = 0; fi < 3; fi++) {
            int st = sts[si], fl = flags[fi];
            int comb = st == 1 && bs[b] && bs[b]->combined;
            int want_hw = fl > 0 ? 1 : fl < 0 ? 0 : comb;
            fpga_aes_choice_t c = fpga_aes_choose(st, bs[b], fl);
            fpga_aes_line(line, sizeof line, c, st, bs[b], -1);
            const char *want_why = fl > 0 ? "(--aes-hw)" : fl < 0 ? "(--aes-sw)" : comb ? "default with the combined design" : "no combined design";
            int ok = c.hw == want_hw && strstr(line, want_hw ? "AES-GCM backend: hardware (" : "AES-GCM backend: software (") && strstr(line, want_why);
            if (!fl && !comb) ok = ok && strstr(line, bn[b]) && strstr(line, "--aes-hw turns it on") &&
                                  strstr(line, st < 0 ? "no state file" : st == 0 ? "state file not \"combined\"" : "is not a combined one");
            if (!fl && comb)  ok = ok && strstr(line, bn[b]) && strstr(line, "--aes-sw turns it off");
            n++;
            if (!ok) { bad++; printf("    wrong: state %d, preset %s, flag %d -> hw %d, \"%s\"\n", st, bn[b], fl, c.hw, line); }
            else if ((st == 1 && b <= 2) || (st == -1 && b == 0))
                printf("    state %-2d preset %-15s flag %-2d -> %s\n", st, bn[b], fl, line);
            /* and the plan the gateway then builds from it: combined default really attaches AES, --aes-sw does not */
            fpga_setup_in_t in = { st == 1 ? 1 : st, st == 1 ? 1 : 0, st, bs[b], 0, c.hw, NULL };
            fpga_setup_plan_t p; fpga_setup_plan(&in, &p);
            if (comb && p.attach_aes != want_hw) { bad++; printf("    plan: state %d preset %s flag %d attach_aes %d\n", st, bn[b], fl, p.attach_aes); }
        }
        snprintf(lab, sizeof lab, "%d combinations (3 states x 4 presets x neither/--aes-hw/--aes-sw): backend and start-up line right", n);
        CHECK(lab, bad == 0);
        fpga_aes_choice_t c = fpga_aes_choose(1, kc, 0);
        CHECK("combined + kr260_combined, no flag: HARDWARE by default, plan attaches AES", c.hw && c.why == FPGA_AES_WHY_COMBINED_DEFAULT);
        c = fpga_aes_choose(1, kc, -1);
        CHECK("  ...--aes-sw wins over the default: software", !c.hw && c.why == FPGA_AES_WHY_FLAG_SW);
        c = fpga_aes_choose(1, kc, 1);
        CHECK("  ...--aes-hw still forces it on", c.hw && c.why == FPGA_AES_WHY_FLAG_HW);
        CHECK("no state file + kr260_combined: software (unchanged)", !fpga_aes_choose(-1, kc, 0).hw);
        CHECK("state aes + kr260 (single design): software unless --aes-hw (unchanged)", !fpga_aes_choose(0, kr, 0).hw && fpga_aes_choose(0, kr, 1).hw);
        CHECK("combined state on the single-design kr260 preset: software (the mismatch guard keeps both engines off)", !fpga_aes_choose(1, kr, 0).hw);
        c = fpga_aes_choose(1, kc, 0);
        fpga_aes_line(line, sizeof line, c, 1, kc, 0);
        CHECK("hardware chosen but not attached: the line says software for now, and why hardware was chosen",
              strstr(line, "AES-GCM backend: software for now, the AES hardware is not attached") && strstr(line, "default with the combined design"));
        fpga_aes_line(line, sizeof line, c, 1, kc, 1);
        CHECK("  ...attached: \"AES-GCM backend: hardware (default with the combined design: state file \"combined\", preset kr260_combined; --aes-sw turns it off)\"",
              !strcmp(line, "AES-GCM backend: hardware (default with the combined design: state file \"combined\", preset kr260_combined; --aes-sw turns it off)"));
    }
    {
        /* through a real state file and PQ_BOARD, as the gateway reads them */
        char path[] = "/tmp/pq_aes_choice_XXXXXX"; int fd = mkstemp(path); close(fd); setenv("PQ_FPGA_STATE_FILE", path, 1);
        struct { const char *state, *board; int flag, want; } cs[] = {
            { "combined", "kr260_combined", 0, 1 }, { "combined", "kr260_combined", -1, 0 }, { "combined", "kr260_combined", 1, 1 },
            { "combined", "pynqz2", 0, 1 }, { "combined", "kr260", 0, 0 }, { "aes", "kr260", 0, 0 }, { "aes", "kr260", 1, 1 },
            { "keccak", "kr260_combined", 0, 0 }, { NULL, "kr260_combined", 0, 0 }, { "combined", NULL, 0, 0 },
        };
        int ok = 1;
        for (size_t i = 0; i < sizeof cs / sizeof cs[0]; i++) {
            if (cs[i].state) { FILE *f = fopen(path, "w"); fputs(cs[i].state, f); fputs("\n", f); fclose(f); } else unlink(path);
            if (cs[i].board) setenv("PQ_BOARD", cs[i].board, 1); else unsetenv("PQ_BOARD");
            pq_board_reset();
            fpga_aes_choice_t c = fpga_aes_choose(fpga_state_is_combined(), pq_board_get(), cs[i].flag);
            if (c.hw != cs[i].want) { ok = 0; printf("    wrong: state %s board %s flag %d -> %d\n", cs[i].state ? cs[i].state : "(none)", cs[i].board ? cs[i].board : "(unset)", cs[i].flag, c.hw); }
        }
        CHECK("real state file + PQ_BOARD: combined+kr260_combined/pynqz2 -> hardware, --aes-sw -> software, others software unless --aes-hw", ok);
        unlink(path); unsetenv("PQ_BOARD"); unsetenv("PQ_FPGA_STATE_FILE"); pq_board_reset();
    }
#ifdef SRC_DIR
    {
        FILE *f = fopen(SRC_DIR "/gateway.c", "r"); static char g[1 << 22]; size_t n = f ? fread(g, 1, sizeof g - 1, f) : 0; if (f) fclose(f); g[n] = 0;
        int dec = 0, rep = 0, sw = 0;
        for (const char *q = g; (q = strstr(q, "if (rt_aes_decide() < 0) return 2;")); q++) dec++;
        for (const char *q = g; (q = strstr(q, "rt_aes_report(setup_ran);")); q++) rep++;
        for (const char *q = g; (q = strstr(q, "\"--aes-sw\"))")); q++) sw++;
        CHECK("gateway.c: both modes parse --aes-sw, decide before the set-up and print the start-up line after it", dec == 2 && rep == 2 && sw == 2);
        CHECK("  ...the decision is fpga_aes_choose on the state file and the preset", strstr(g, "fpga_aes_choose(fpga_state_is_combined(), pq_board_get(), g_aes_flag)") != NULL);
    }
#endif

    printf("\n%d/%d passed\n", tests_passed, tests_run);
    return tests_passed == tests_run ? 0 : 1;
}
