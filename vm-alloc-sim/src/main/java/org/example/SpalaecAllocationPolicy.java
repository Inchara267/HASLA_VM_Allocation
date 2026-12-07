package org.example;

import org.cloudsimplus.hosts.Host;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * SPALAEC — Secure and Performant Allocation for Low Attacker's Efficiency and Coverage.
 * (Sane et al., IEEE Access 2024, Section IV-D / Algorithm 4)
 *
 * Buckets suitable hosts by security level x balanced status, in priority order:
 *   mostSecureBalanced > semiSecureBalanced > mostSecure > semiSecure > noFactors
 * Within the chosen bucket, per Section IV-D ("does not launch new free hosts"),
 * prefers an already-used (non-empty) host with the fewest VMs, and only falls
 * back to an empty host if the bucket has no non-empty host available.
 */
public class SpalaecAllocationPolicy {

    public static Host findHost(SecureVm vm, List<Host> hostList, int maxVmsPerHost) {
        List<Host> suitable = hostList.stream()
                .filter(h -> h.isSuitableForVm(vm))
                .toList();

        if (suitable.isEmpty()) {
            return Host.NULL;
        }

        List<Host> mostSecureBalanced = new ArrayList<>();
        List<Host> semiSecureBalanced = new ArrayList<>();
        List<Host> mostSecure = new ArrayList<>();
        List<Host> semiSecure = new ArrayList<>();
        List<Host> noFactors = new ArrayList<>();

        for (Host host : suitable) {
            double e = SecurityMetrics.efficiency(vm, host, hostList);
            double c = SecurityMetrics.coverage(vm, host, hostList);
            boolean balanced = host.getVmList().size() < maxVmsPerHost;

            boolean isMostSecure = (e == 0.0 && c == 0.0);
            boolean isSemiSecure = (e > 0.0 && e <= 0.2) && (c > 0.0 && c <= 0.15);

            if (isMostSecure) {
                mostSecure.add(host);
                if (balanced) mostSecureBalanced.add(host);
            } else if (isSemiSecure) {
                semiSecure.add(host);
                if (balanced) semiSecureBalanced.add(host);
            } else {
                noFactors.add(host);
            }
        }

        List<Host> chosenBucket =
                !mostSecureBalanced.isEmpty() ? mostSecureBalanced :
                        !semiSecureBalanced.isEmpty() ? semiSecureBalanced :
                                !mostSecure.isEmpty() ? mostSecure :
                                        !semiSecure.isEmpty() ? semiSecure :
                                                noFactors;

        if (chosenBucket.isEmpty()) {
            return Host.NULL;
        }

        return pickPreferringNonEmpty(chosenBucket);
    }

    // Prefer the least-loaded NON-EMPTY host in the list (to avoid using a new
    // free host); only fall back to an empty host if none is non-empty.
    private static Host pickPreferringNonEmpty(List<Host> candidates) {
        Host bestNonEmpty = null;
        int bestNonEmptyCount = Integer.MAX_VALUE;
        Host firstEmpty = null;

        for (Host h : candidates) {
            int count = h.getVmList().size();
            if (count > 0) {
                if (count < bestNonEmptyCount) {
                    bestNonEmptyCount = count;
                    bestNonEmpty = h;
                }
            } else if (firstEmpty == null) {
                firstEmpty = h;
            }
        }

        return bestNonEmpty != null ? bestNonEmpty : firstEmpty;
    }
}