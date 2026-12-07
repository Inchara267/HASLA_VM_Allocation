package org.example;

import org.cloudsimplus.hosts.Host;
import org.cloudsimplus.vms.Vm;

import java.util.ArrayList;
import java.util.List;

public class SecurityMetrics {

    // Loss difference threshold: paper says "high" when difference >= 4
    private static final double LOSS_THRESHOLD = 4.0;

    /**
     * Efficiency E(VM(A_i, δ)) — Equation 1.
     * candidateHost: the host we are TESTING as a placement for newVm.
     * allHosts: full host list, used to find where legitimate users' VMs already are.
     */
    public static double efficiency(SecureVm newVm, Host candidateHost, List<Host> allHosts) {
        List<SecureVm> attackerVms = vmsOfOwnerIfPlacedOn(newVm, candidateHost);
        if (attackerVms.isEmpty()) return 0.0;

        int idepCount = 0;
        for (SecureVm vm : attackerVms) {
            if (canLaunchInterdependencyAttack(vm, candidateHost, allHosts)) {
                idepCount++;
            }
        }
        return (double) idepCount / attackerVms.size();
    }

    /**
     * Coverage C(VM(U_i, δ)) — Equation 4.
     * Checks, for the legitimate users already hosted, how many of THEIR vms
     * become vulnerable if newVm (attacker) is placed on candidateHost.
     */
    public static double coverage(SecureVm newVm, Host candidateHost, List<Host> allHosts) {
        List<SecureVm> targetVms = otherUsersVmsOn(candidateHost, newVm.getOwnerId());
        if (targetVms.isEmpty()) return 0.0;

        int vulnerableCount = 0;
        for (SecureVm vm : targetVms) {
            if (Math.abs(vm.getPotentialLoss() - newVm.getPotentialLoss()) >= LOSS_THRESHOLD) {
                vulnerableCount++;
            }
        }
        return (double) vulnerableCount / targetVms.size();
    }

    // Returns [newVm] treated as if it were already placed on candidateHost,
    // i.e. simulates "what if we allocate newVm here" for efficiency calc.
    private static List<SecureVm> vmsOfOwnerIfPlacedOn(SecureVm newVm, Host candidateHost) {
        List<SecureVm> list = new ArrayList<>();
        list.add(newVm);
        return list;
    }

    // A VM "can launch" the interdependency attack if, on the host we're
    // testing, there is at least one other user's VM with a high loss difference.
    private static boolean canLaunchInterdependencyAttack(SecureVm attackerVm, Host candidateHost, List<Host> allHosts) {
        for (Vm hostedVm : candidateHost.getVmList()) {
            if (!(hostedVm instanceof SecureVm secVm)) continue;
            if (secVm.getOwnerId() == attackerVm.getOwnerId()) continue; // same user, skip
            if (Math.abs(secVm.getPotentialLoss() - attackerVm.getPotentialLoss()) >= LOSS_THRESHOLD) {
                return true;
            }
        }
        return false;
    }

    // All VMs already on candidateHost belonging to a DIFFERENT owner than excludeOwnerId
    private static List<SecureVm> otherUsersVmsOn(Host candidateHost, int excludeOwnerId) {
        List<SecureVm> list = new ArrayList<>();
        for (Vm v : candidateHost.getVmList()) {
            if (v instanceof SecureVm secVm && secVm.getOwnerId() != excludeOwnerId) {
                list.add(secVm);
            }
        }
        return list;
    }
}