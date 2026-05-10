CC     = gcc
CFLAGS = -Wall -Wextra -std=c11 -I./include
LMATH  = -lm
LTHRD  = -lpthread

# ── Source groups ─────────────────────────────────────────────────────────────
SCORE_SRCS   = src/risk_scores.c
ERS_SRCS     = src/risk_ers.c $(SCORE_SRCS) src/risk_config.c
DEC_SRCS     = src/risk_decision.c $(ERS_SRCS)
SESSION_SRCS = src/risk_session.c
COLLECT_SRCS = src/risk_collect.c
API_SRCS     = src/risk_api.c $(DEC_SRCS) $(SESSION_SRCS) $(COLLECT_SRCS)

# ── Full library ──────────────────────────────────────────────────────────────
.PHONY: all

all:
	@echo "── building librisk.a ───────────────────────────────"
	$(CC) $(CFLAGS) -c src/risk_config.c   -o /tmp/risk_config.o
	$(CC) $(CFLAGS) -c src/risk_session.c  -o /tmp/risk_session.o
	$(CC) $(CFLAGS) -c src/risk_scores.c   -o /tmp/risk_scores.o
	$(CC) $(CFLAGS) -c src/risk_ers.c      -o /tmp/risk_ers.o
	$(CC) $(CFLAGS) -c src/risk_decision.c -o /tmp/risk_decision.o
	$(CC) $(CFLAGS) -c src/risk_collect.c  -o /tmp/risk_collect.o
	$(CC) $(CFLAGS) -c src/risk_api.c      -o /tmp/risk_api.o
	ar rcs librisk.a \
	    /tmp/risk_config.o /tmp/risk_session.o /tmp/risk_scores.o \
	    /tmp/risk_ers.o /tmp/risk_decision.o /tmp/risk_collect.o \
	    /tmp/risk_api.o
	@echo "Built librisk.a"

# ── Phase 2: pure scoring math ────────────────────────────────────────────────
.PHONY: scores ers decisions synthetic phase2

scores:
	@echo "── test_scores ──────────────────────────────────────"
	$(CC) $(CFLAGS) tests/test_scores.c $(SCORE_SRCS) $(LMATH) -o /tmp/test_scores
	/tmp/test_scores

ers:
	@echo "── test_ers ─────────────────────────────────────────"
	$(CC) $(CFLAGS) tests/test_ers.c $(ERS_SRCS) $(LMATH) -o /tmp/test_ers
	/tmp/test_ers

decisions:
	@echo "── test_decision ────────────────────────────────────"
	$(CC) $(CFLAGS) tests/test_decision.c $(DEC_SRCS) $(LMATH) -o /tmp/test_decision
	/tmp/test_decision

synthetic:
	@echo "── synthetic_runner ─────────────────────────────────"
	$(CC) $(CFLAGS) tests/synthetic_runner.c $(DEC_SRCS) $(LMATH) -o /tmp/synthetic_runner
	/tmp/synthetic_runner

phase2: scores ers decisions synthetic
	@echo ""
	@echo "══ Phase 2 complete ════════════════════════════════"

# ── Unit tests ────────────────────────────────────────────────────────────────
.PHONY: test_config test_session collect

test_config:
	@echo "── test_config ──────────────────────────────────────"
	$(CC) $(CFLAGS) tests/test_config.c src/risk_config.c $(LMATH) -o /tmp/test_config
	/tmp/test_config

test_session:
	@echo "── test_session ─────────────────────────────────────"
	$(CC) $(CFLAGS) tests/test_session.c $(SESSION_SRCS) $(LMATH) -o /tmp/test_session
	/tmp/test_session

collect:
	@echo "── test_collect ─────────────────────────────────────"
	$(CC) $(CFLAGS) tests/test_collect.c $(COLLECT_SRCS) $(LMATH) -o /tmp/test_collect
	/tmp/test_collect

# ── Integration test (no root, uses mock /proc + test mode) ───────────────────
.PHONY: integration

integration:
	@echo "── test_integration ─────────────────────────────────"
	$(CC) $(CFLAGS) tests/test_integration.c $(API_SRCS) \
	    $(LMATH) $(LTHRD) -o /tmp/test_integration
	/tmp/test_integration

# ── Gateway patch type-check ──────────────────────────────────────────────────
# Verifies that gateway_risk_patch.c compiles cleanly against risk_engine.h
# without needing the full gateway source tree.
.PHONY: patch

patch:
	@echo "── patch type-check ─────────────────────────────────"
	$(CC) $(CFLAGS) -c gateway_risk_patch.c \
	    -o /tmp/patch_check.o
	@echo "Patch compiles cleanly ✓"

# ── Housekeeping ──────────────────────────────────────────────────────────────
.PHONY: clean

clean:
	rm -f /tmp/test_scores /tmp/test_ers /tmp/test_decision \
	      /tmp/synthetic_runner /tmp/test_config /tmp/test_session \
	      /tmp/test_collect /tmp/test_integration \
	      /tmp/patch_check.o /tmp/risk_*.o librisk.a
