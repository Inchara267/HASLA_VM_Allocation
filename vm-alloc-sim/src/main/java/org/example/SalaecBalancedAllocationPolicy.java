package org.example;

import org.cloudsimplus.hosts.Host;

import java.util.Comparator;
import java.util.List;

/**
 * SALAEC-B — Balanced Secure Allocation for Low Attacker's Efficiency and Coverage.
 * (Sane et al., IEEE Access 2024, Section IV-C / Algorithm 3)
 *
 * Extends SALAEC with a cap N on VMs per host to prevent overuse:
 *   1) If the SALAEC-chosen secure host has fewer than N VMs, use it.
 *   2) If EVERY suitable host is already at N VMs, use the secure host anyway
 *      (no better option exists).
 *   3) Otherwise the secure host is full but other hosts have room — fall back
 *      to the LEAST-loaded suitable host (fewest VMs) to keep load balanced.
 */
public class SalaecBalancedAllocationPolicy {

    public static Host findSecureBalancedHost(SecureVm vm, List<Host> hostList, int maxVmsPerHost) {
        Host secHost = SalaecAllocationPolicy.findSecureHost(vm, hostList);

        if (secHost == Host.NULL || secHost == null) {
            return Host.NULL;
        }

        if (secHost.getVmList().size() < maxVmsPerHost) {
            return secHost;
        }

        boolean allHostsFull = hostList.stream()
                .filter(h -> h.isSuitableForVm(vm))
                .allMatch(h -> h.getVmList().size() >= maxVmsPerHost);

        if (allHostsFull) {
            return secHost;
        }

        return findLeastLoadedSuitableHost(vm, hostList);
    }

    private static Host findLeastLoadedSuitableHost(SecureVm vm, List<Host> hostList) {
        return hostList.stream()
                .filter(h -> h.isSuitableForVm(vm))
                .min(Comparator.comparingInt(h -> h.getVmList().size()))
                .orElse(Host.NULL);
    }
}