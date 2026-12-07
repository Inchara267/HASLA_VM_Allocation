# Dynamic research prototype (separate from original IEEE-style sweep)

Run `org.example.DynamicExperimentRunner` in IntelliJ (Java 17+) to produce a compact CSV-style comparison. `org.example.Main` is preserved and runs the original six-policy snapshot sweep.

This is a **standalone Java event-loop model**, not CloudSim Plus event simulation. Its simplified comparison methods (`SECURE_BEST_FIT`, `SECURE_BALANCED`) are NOT faithful implementations of SALAEC/SPALAEC/PSSF and must not be labeled as such. The original five implementations are untouched and remain in the old experiment; cross-experiment energy values are NOT comparable.

The dynamic model uses 30 hosts of 8 VM slots each, 240 arriving jobs, 240 simulated minutes, 30 matched random seeds, and uniform lifetime prediction errors of 0%, 25%, or 50%. An empty host is assumed to power off instantly. Active host power is 250 W × (0.70 + 0.30 × utilization). Summing one-minute samples / 60 gives Wh. No migrations, startup cost, cooling, heterogeneous VM CPU demand, or CloudSim event scheduling. The scheduler sees predicted lifetimes only; the simulation engine uses actual departure times to remove jobs. Risk is an explicit co-residency proxy based on different tenants and potential-loss gap ≥4; it is not observed exploitation.

The proposed policy chooses only hosts with zero modeled co-residency risk and then favors consolidation and predicted departure alignment. `NO_LIFETIME` has identical security constraints and consolidation behavior without departure alignment. This is an ablation, not verified novelty.

## Scientific limitations and next steps
1. Validate all five baseline algorithms against Algorithms 1–4 of the 2024 IEEE Access paper, especially selection priority and same-tenant semantics.
2. Port the same dynamic event trace into CloudSim Plus if a full CloudSim event-based claim is required.
3. Measure rejection, utilization, and energy under realistic workloads; compare matched seeds and confidence intervals. Zero modeled exposure is a consequence of the hard security constraint, not evidence of practical attack immunity.
4. Assess lifetime prediction quality and cases where estimated durations are unavailable.
5. Verify novelty from full-text related work before making publication claims.
