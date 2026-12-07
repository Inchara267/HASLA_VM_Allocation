package org.example;

import org.cloudsimplus.hosts.Host;
import org.cloudsimplus.hosts.HostSimple;
import org.cloudsimplus.resources.Pe;
import org.cloudsimplus.resources.PeSimple;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

public class ExperimentRunner {

    private static final int NUM_HOSTS = 150;
    private static final int NUM_LEGIT_VMS = 25;
    private static final int MAX_VMS_PER_HOST_N = 10;   // SALAEC-B / SPALAEC balancing cap
    private static final int PSSF_N_STAR = 3;            // PSSF-Balanced per-user cap (paper's own tested value)
    private static final int PSSF_GROUP_SIZE = 15;        // PSSF-Balanced NG (paper's suggested ~10% of servers)

    private static final double P_MAX = 250.0;

    @FunctionalInterface
    public interface AllocationPolicy {
        Host selectHost(SecureVm vm, List<Host> hosts, Map<Host, Integer> hostIndex);
    }

    public static final AllocationPolicy SALAEC =
            (vm, hosts, idx) -> SalaecAllocationPolicy.findSecureHost(vm, hosts);

    public static final AllocationPolicy SALAEC_B =
            (vm, hosts, idx) -> SalaecBalancedAllocationPolicy.findSecureBalancedHost(vm, hosts, MAX_VMS_PER_HOST_N);

    public static final AllocationPolicy SPALAEC =
            (vm, hosts, idx) -> SpalaecAllocationPolicy.findHost(vm, hosts, MAX_VMS_PER_HOST_N);

    public static final AllocationPolicy PSSF_LEAST =
            (vm, hosts, idx) -> PssfLeastAllocationPolicy.findHost(vm, hosts);

    public static final AllocationPolicy TIME_AWARE =
            (vm, hosts, idx) -> TimeAwareSecureAllocationPolicy.findHost(vm, hosts, (int) vm.getLaunchDelay());

    public static final AllocationPolicy PSSF_BALANCED =
            (vm, hosts, idx) -> PssfBalancedAllocationPolicy.findHost(vm, hosts, idx, PSSF_N_STAR, PSSF_GROUP_SIZE);

    public record TrialResult(
            double avgEfficiency,
            double avgCoverage,
            double workloadBalance,
            double usableHosts,
            double powerConsumption,
            int placedAttackers,
            int activeLegitimate,
            int exposedLegitimate,
            int successfulAttackers
    ) {}

    // Experimental extension: each legitimate VM has a lifetime of 40..140
    // simulated time units. The attacker batch arrives at time delta.
    // We rebuild the host state at that time instead of calling unsupported
    // CloudSim VM-destruction APIs. This is a snapshot model, not event simulation.
    private record LegitimatePlacement(int ownerId, int securityLevel,
                                       int hostIndex, int lifetime) {}

    public static TrialResult runSingleTrial(AllocationPolicy policy, int attackerVmCount,
                                              int delta, Random rng) {
        // Initial snapshot at time zero: all legitimate VMs are placed.
        List<Host> initialHosts = makeHosts(NUM_HOSTS);
        Map<Host, Integer> initialIndex = indexHosts(initialHosts);
        List<LegitimatePlacement> placements = new ArrayList<>();
        int nextOwnerId = 1;

        for (int i = 0; i < NUM_LEGIT_VMS; i++) {
            int ownerId = nextOwnerId++;
            int securityLevel = rng.nextInt(11);
            int lifetime = 40 + rng.nextInt(101); // documented experimental assumption
            SecureVm vm = new SecureVm(2500, 1, ownerId, securityLevel);
            vm.setLaunchDelay(0);
            vm.setExpectedEndTime(lifetime);
            Host chosen = policy.selectHost(vm, initialHosts, initialIndex);
            if (chosen != Host.NULL) {
                chosen.createVm(vm);
                if (vm.getHost() != chosen) continue;
                placements.add(new LegitimatePlacement(
                        ownerId, securityLevel, initialIndex.get(chosen), lifetime));
            }
        }

        // Snapshot at time delta: fresh hosts, retaining only active legitimate VMs.
        // Recreating hosts avoids inconsistent CPU/RAM accounting after manual list removal.
        List<Host> hosts = makeHosts(NUM_HOSTS);
        Map<Host, Integer> hostIndex = indexHosts(hosts);
        IdentityHashMap<Host, Integer> selectionCounts = new IdentityHashMap<>();
        for (Host host : hosts) selectionCounts.put(host, 0);

        for (LegitimatePlacement placement : placements) {
            if (placement.lifetime() <= delta) continue;
            Host host = hosts.get(placement.hostIndex());
            SecureVm vm = new SecureVm(2500, 1,
                    placement.ownerId(), placement.securityLevel());
            vm.setLaunchDelay(0);
            vm.setExpectedEndTime(placement.lifetime());
            host.createVm(vm);
            if (vm.getHost() == host) {
                selectionCounts.merge(host, 1, Integer::sum);
            }
        }

        List<SecureVm> attackerVms = new ArrayList<>();
        int attackerOwnerId = nextOwnerId;
        for (int i = 0; i < attackerVmCount; i++) {
            SecureVm vm = new SecureVm(2500, 1, attackerOwnerId, rng.nextInt(11));
            vm.setLaunchDelay(delta);
            vm.setAttacker(true);
            Host chosen = policy.selectHost(vm, hosts, hostIndex);
            if (chosen != Host.NULL) {
                chosen.createVm(vm);
                if (vm.getHost() != chosen) continue;
                selectionCounts.merge(chosen, 1, Integer::sum);
                attackerVms.add(vm);
            }
        }

        // Group-level attack outcomes, not an average of per-VM hypothetical scores.
        // Efficiency: fraction of placed attacker VMs co-resident with at least
        // one active legitimate VM whose loss difference reaches the threshold.
        // Coverage: fraction of active legitimate VMs exposed to at least one
        // placed attacker VM. These are explicit experimental proxy definitions.
        int successfulAttackers = 0, exposedLegitimate = 0, activeLegitimate = 0;
        for (SecureVm attacker : attackerVms) {
            boolean success = false;
            for (org.cloudsimplus.vms.Vm candidate : attacker.getHost().getVmList()) {
                if (!(candidate instanceof SecureVm legitimate) || legitimate.isAttacker()) continue;
                if (Math.abs(legitimate.getPotentialLoss() - attacker.getPotentialLoss()) >= 4.0) {
                    success = true;
                    break;
                }
            }
            if (success) successfulAttackers++;
        }
        for (Host host : hosts) {
            for (org.cloudsimplus.vms.Vm candidate : host.getVmList()) {
                if (!(candidate instanceof SecureVm legitimate) || legitimate.isAttacker()) continue;
                activeLegitimate++;
                boolean exposed = false;
                for (org.cloudsimplus.vms.Vm peer : host.getVmList()) {
                    if (!(peer instanceof SecureVm attacker) || !attacker.isAttacker()) continue;
                    if (Math.abs(legitimate.getPotentialLoss() - attacker.getPotentialLoss()) >= 4.0) {
                        exposed = true;
                        break;
                    }
                }
                if (exposed) exposedLegitimate++;
            }
        }
        double avgE = attackerVms.isEmpty() ? 0 : (double) successfulAttackers / attackerVms.size();
        double avgC = activeLegitimate == 0 ? 0 : (double) exposedLegitimate / activeLegitimate;

        double wb = PerformanceMetrics.workloadBalance(
                new ArrayList<>(selectionCounts.values()));
        int usedHosts = 0;
        List<Double> utilizations = new ArrayList<>();
        for (Host h : hosts) {
            int vmCount = h.getVmList().size();
            if (vmCount > 0) {
                usedHosts++;
                utilizations.add(Math.min(1.0,
                        (double) vmCount / h.getPeList().size()));
            }
        }
        double uh = PerformanceMetrics.usableHosts(usedHosts, NUM_HOSTS);
        double power = PerformanceMetrics.powerConsumption(utilizations, P_MAX);
        return new TrialResult(avgE, avgC, wb, uh, power,
                attackerVms.size(), activeLegitimate, exposedLegitimate, successfulAttackers);
    }

    private static Map<Host, Integer> indexHosts(List<Host> hosts) {
        Map<Host, Integer> indices = new IdentityHashMap<>();
        for (int i = 0; i < hosts.size(); i++) indices.put(hosts.get(i), i);
        return indices;
    }

    public static void runFullSweep(AllocationPolicy policy, String label) {
        int[] deltas = {0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100};
        int[] attackerCounts = {10, 20, 30, 40, 50, 60, 70, 80, 90, 100};
        int repetitions = 100;

        System.out.println();
        System.out.println("==== " + label + " ====");
        System.out.printf("%-8s %-13s %-10s %-10s %-10s %-10s %-12s %-12s %-12s %-12s%n",
                "delta", "requested", "avgE", "avgC", "avgWb", "power(W)",
                "placed", "placeRate", "exposed", "activeLegit");

        for (int delta : deltas) {
            for (int count : attackerCounts) {
                double sumE = 0, sumC = 0, sumWb = 0, sumP = 0;
                double sumPlaced = 0, sumExposed = 0, sumActive = 0;

                for (int r = 0; r < repetitions; r++) {
                    Random rng = new Random(12345L + 1000003L * count + r);
                    TrialResult result = runSingleTrial(policy, count, delta, rng);
                    sumE += result.avgEfficiency();
                    sumC += result.avgCoverage();
                    sumWb += result.workloadBalance();
                    sumP += result.powerConsumption();
                    sumPlaced += result.placedAttackers();
                    sumExposed += result.exposedLegitimate();
                    sumActive += result.activeLegitimate();
                }

                System.out.printf("%-8d %-13d %-10.4f %-10.4f %-10.4f %-10.2f %-12.2f %-12.4f %-12.2f %-12.2f%n",
                        delta, count, sumE / repetitions, sumC / repetitions,
                        sumWb / repetitions, sumP / repetitions,
                        sumPlaced / repetitions, sumPlaced / (repetitions * count),
                        sumExposed / repetitions, sumActive / repetitions);
            }
        }
    }

    private static List<Host> makeHosts(int count) {
        List<Host> hosts = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            List<Pe> peList = new ArrayList<>();
            for (int p = 0; p < 16; p++) peList.add(new PeSimple(2600));
            hosts.add(new HostSimple(24576, 128000, 128000, peList));
        }
        return hosts;
    }
}