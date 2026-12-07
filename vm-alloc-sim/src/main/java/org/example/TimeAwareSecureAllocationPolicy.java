package org.example;

import org.cloudsimplus.hosts.Host;
import org.cloudsimplus.vms.Vm;
import java.util.List;

/**
 * PROPOSED experimental policy, not a verified novel published algorithm.
 * Scores eligible hosts using prospective co-residency risk, power/host reuse,
 * load balance, and the departure horizon of resident legitimate VMs.
 * The end-time estimates are an oracle assumption used for a first experiment.
 */
public final class TimeAwareSecureAllocationPolicy {
    private TimeAwareSecureAllocationPolicy() {}

    public static Host findHost(SecureVm vm, List<Host> hosts, int arrivalTime) {
        Host best = Host.NULL;
        double bestScore = Double.POSITIVE_INFINITY;
        for (Host h : hosts) {
            if (!h.isSuitableForVm(vm)) continue;
            int occupants = h.getVmList().size();
            if (occupants >= 10) continue; // balancing cap
            int risky = 0, otherUsers = 0;
            double remaining = 0;
            for (Vm resident : h.getVmList()) {
                if (!(resident instanceof SecureVm other)) continue;
                if (other.getOwnerId() == vm.getOwnerId()) continue;
                otherUsers++;
                if (Math.abs(other.getPotentialLoss() - vm.getPotentialLoss()) >= 4.0) risky++;
                if (other.getExpectedEndTime() != Integer.MAX_VALUE) {
                    remaining += Math.max(0, other.getExpectedEndTime() - arrivalTime);
                }
            }
            // Risk dominates all performance terms. A free host incurs a power cost.
            double riskPenalty = 1000.0 * risky;
            double newHostPenalty = occupants == 0 ? 10.0 : 0.0;
            double loadPenalty = 0.8 * occupants * occupants;
            // Prefer shorter expected co-residency only when risk is equal.
            double exposurePenalty = otherUsers == 0 ? 0 : 0.02 * remaining;
            double score = riskPenalty + newHostPenalty + loadPenalty + exposurePenalty;
            if (score < bestScore) { bestScore = score; best = h; }
        }
        return best;
    }
}
