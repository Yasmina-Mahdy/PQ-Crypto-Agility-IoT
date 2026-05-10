#ifndef RISK_DECISION_H
#define RISK_DECISION_H

/*
 * risk_decision.h — Maps an ERS result to a risk_kem_mode_t + rekey flag.
 * compute_decision is pure: no state writes, no I/O.
 */

#include "risk_ers.h"

/*
 * compute_decision — map an ERSResult to a RiskDecision.
 *
 * session_id:  string key placed in the returned decision
 * ers_result:  output of compute_ers for this scoring cycle
 * session:     read-only (used for rekey delta check; may be NULL)
 * config:      gateway config supplying thresholds and available_modes
 *
 * Does NOT write to session. The scoring loop updates session state after
 * calling this. Keeping it pure makes it independently unit-testable.
 */
RiskDecision compute_decision(const uint8_t *session_id,
                              const ERSResult *ers_result,
                              const SessionState *session,
                              const GatewayConfig *config);

#endif /* RISK_DECISION_H */
