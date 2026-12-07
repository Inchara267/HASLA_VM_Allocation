# Time-aware secure VM allocation — experimental extension

## Status
This is an experimental prototype, **not a verified novel contribution or a validated reproduction** of the IEEE Access 2024 paper. It uses a snapshot model (not an event-driven CloudSim run). The source is designed for Java 17 and CloudSim Plus 8.5.0. Compile and run it in IntelliJ; this archive has not been compiled in the authoring environment.

## Changes
- Preserves five baseline policies.
- Adds `TimeAwareSecureAllocationPolicy` as sixth policy.
- Stores expected VM departure time in `SecureVm` and rebuilds active hosts at attacker arrival.
- Uses group-level attack efficiency (fraction of attacker VMs successfully co-resident with a sufficiently different legitimate VM) and coverage (fraction of active legitimate VMs exposed to at least one attacker VM). These are **proxy metrics** and must not be labeled exact reproductions of the paper equations without validation.
- Uses the same seed across policies for a fixed attacker count and repetition. Caveat: policy-specific random draws in PSSF-Balanced are not seeded and must be fixed for strict reproducibility.

## Proposed score (lower is better)
`1000 * riskyLegitimateNeighbors + 10 * isEmptyHost + 0.8 * currentVmCount^2 + 0.02 * sumRemainingLifetimesOfOtherUsers`

Host must be suitable and have fewer than 10 VMs. Risk dominates performance penalties under typical configurations. VM end times are known to the algorithm, an **oracle assumption**. A defensible research version should use estimated lifetimes and compare prediction errors.

## Required validation before research claims
1. Compile and run all six policies.
2. Confirm active VM counts decrease as delta increases, and no expired VMs remain.
3. Test risk/coverage calculations on tiny hand-constructed placements with known outcomes.
4. Verify the baseline implementations against paper pseudocode and equations.
5. Compare energy/security/load across matched scenarios, multiple seeds, confidence intervals, and ablations (remove timing term; remove power term).
6. Conduct targeted literature review before claiming novelty.

## For Monday
Say: 'I implemented five reference allocation strategies and developed a preliminary time-aware risk-and-power-aware allocation heuristic. I am validating security metrics and testing the proposed heuristic against the baselines.'


## Metric diagnostics (November 2026)

The original research extension already evaluates group-level attacker efficiency and legitimate-VM exposure **after allocation**. This version preserves those proxy definitions and adds the following diagnostics to the printed results:

- `requested`: attacker VMs requested per trial.
- `placed`: average attacker VMs actually placed.
- `placeRate`: placed / requested, averaged across repetitions.
- `exposed`: average number of legitimate VMs meeting the simulated co-residency loss-difference condition.
- `activeLegit`: average legitimate VMs still running at the attacker's arrival time.

`avgE` uses placed attackers as denominator, so always examine it alongside `placeRate`. `avgC` uses active legitimate VMs as denominator. Both are simulated *risk proxies*, not proof that an attack was executed. The base paper's metric definitions must be checked separately before claiming replication.
