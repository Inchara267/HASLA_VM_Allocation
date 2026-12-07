package org.example;

import org.cloudsimplus.hosts.Host;

import java.util.List;

/**
 * SALAEC — Secure Allocation for Low Attacker's Efficiency and Coverage.
 * (Sane et al., IEEE Access 2024, Section IV-A / Algorithm 1 & 2)
 *
 * For a new VM, evaluates efficiency (Eq. 1) and coverage (Eq. 4) on every
 * suitable host as if the VM were placed there, and picks the host that:
 *   1) minimizes efficiency,
 *   2) breaks ties by minimizing coverage,
 *   3) breaks remaining ties by preferring the host with more VMs already
 *      hosted (this is what keeps SALAEC's host count low, per Section IV-B).
 */
public class SalaecAllocationPolicy {

    public static Host findSecureHost(SecureVm vm, List<Host> hostList) {
        List<Host> suitable = hostList.stream()
                .filter(h -> h.isSuitableForVm(vm))
                .toList();

        if (suitable.isEmpty()) {
            return Host.NULL;
        }

        Host best = null;
        double bestEfficiency = Double.MAX_VALUE;
        double bestCoverage = Double.MAX_VALUE;
        int bestVmCount = -1;

        for (Host host : suitable) {
            double e = SecurityMetrics.efficiency(vm, host, hostList);
            double c = SecurityMetrics.coverage(vm, host, hostList);
            int vmCount = host.getVmList().size();

            boolean better =
                    best == null
                            || e < bestEfficiency
                            || (e == bestEfficiency && c < bestCoverage)
                            || (e == bestEfficiency && c == bestCoverage && vmCount > bestVmCount);

            if (better) {
                best = host;
                bestEfficiency = e;
                bestCoverage = c;
                bestVmCount = vmCount;
            }
        }

        return best;
    }
}