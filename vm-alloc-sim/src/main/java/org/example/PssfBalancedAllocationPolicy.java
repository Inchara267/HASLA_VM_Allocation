package org.example;

import org.cloudsimplus.hosts.Host;
import org.cloudsimplus.vms.Vm;

import java.util.*;

/**
 * PSSF-Balanced -- Previously-Selected-Servers-First policy.
 * Source: Y. Han, J. Chan, T. Alpcan, C. Leckie, "Using Virtual Machine
 * Allocation Policies to Defend against Co-Resident Attacks in Cloud
 * Computing," IEEE TDSC vol. 14 no. 1, 2017 -- Algorithm 1.
 * (This is Sane et al.'s reference [14], cited but not detailed in their
 * paper; sourced directly from Han et al. 2017 for fidelity.)
 *
 * hostIndex must be a stable identity-based map from each Host object to
 * its fixed position in the datacenter (0..N-1) -- NOT host.getId() or
 * hostList.indexOf(), since standalone Host objects here all share id=-1.
 */
public class PssfBalancedAllocationPolicy {

    private static final Random RNG = new Random();

    public static Host findHost(SecureVm vm, List<Host> hostList, Map<Host, Integer> hostIndex,
                                int nStar, int groupSize) {
        List<Host> pssList = new ArrayList<>();
        List<Host> npssList = new ArrayList<>();

        for (Host h : hostList) {
            if (!h.isSuitableForVm(vm)) continue;

            int countForUser = 0;
            boolean hostedByUser = false;
            for (Vm v : h.getVmList()) {
                if (v instanceof SecureVm sv && sv.getOwnerId() == vm.getOwnerId()) {
                    hostedByUser = true;
                    countForUser++;
                }
            }

            if (hostedByUser) {
                if (countForUser < nStar) {
                    pssList.add(h);
                }
                // else: excluded entirely -- matches the paper's pseudocode
                // (no else-branch at line 5, only at line 4)
            } else {
                npssList.add(h);
            }
        }

        if (!pssList.isEmpty()) {
            return pssList.get(RNG.nextInt(pssList.size()));
        }

        if (npssList.isEmpty()) {
            return Host.NULL;
        }

        npssList.sort(Comparator
                .comparingInt((Host h) -> hostIndex.get(h) / groupSize)
                .thenComparing(h -> -freeResourceScore(h)));

        Host first = npssList.get(0);
        int firstGroup = hostIndex.get(first) / groupSize;
        long firstScore = freeResourceScore(first);

        List<Host> tied = npssList.stream()
                .filter(h -> hostIndex.get(h) / groupSize == firstGroup && freeResourceScore(h) == firstScore)
                .toList();

        return tied.get(RNG.nextInt(tied.size()));
    }

    // "resources left" -- using free PE count as the resource metric
    private static long freeResourceScore(Host h) {
        return h.getFreePesNumber();
    }
}