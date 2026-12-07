
package org.example;

import java.util.*;
import org.jfree.data.category.DefaultCategoryDataset;

public final class DynamicExperimentRunner {

    private static final int HOSTS = 30;
    private static final int CAPACITY = 8;
    private static final int HORIZON = 240;
    private static final int REPEATS = 30;

    private static final double P_MAX = 250;
    private static final double IDLE_FRACTION = 0.70;

    private static final int[] WORKLOADS = {
            240, 360, 480
    };

    private static final double[] ERRORS = {
            0.0, 0.25, 0.50
    };

    private enum Policy {
        SECURE_BEST_FIT,
        SECURE_BALANCED,
        NO_LIFETIME,
        LIFETIME_AWARE,
        HYBRID_HASLA
    }

    private record Job(
            int id,
            int owner,
            int security,
            int arrival,
            int departure,
            int predictedDuration,
            boolean attacker) {}

    private static final class Machine {
        final List<Job> jobs = new ArrayList<>();
    }

    private record Result(
            double energyWh,
            double exposure,
            double acceptance,
            double avgHosts,
            double loadVariance,
            double rejection,
            double energyPerVM) {}

    // Generate different workload sizes

    private static List<Job> workload(
            long seed, double error, int jobCount) {

        Random r = new Random(seed);
        List<Job> jobs = new ArrayList<>();

        for (int id = 0; id < jobCount; id++) {

            boolean attacker = id % 5 == 0;

            int owner = attacker ?
                    999 : 1 + r.nextInt(50);

            int arrival = r.nextInt(180);
            int duration = 25 + r.nextInt(100);

            int predicted = Math.max(1,
                    (int) Math.round(duration *
                            (1 + error *
                                    (2 * r.nextDouble() - 1))));

            jobs.add(new Job(
                    id,
                    owner,
                    r.nextInt(11),
                    arrival,
                    arrival + duration,
                    predicted,
                    attacker
            ));
        }

        jobs.sort(
                Comparator.comparingInt(Job::arrival)
                        .thenComparingInt(Job::id)
        );

        return jobs;
    }

    // Security risk constraint

    private static boolean risky(
            Job incoming, Job existing) {

        return incoming.owner != existing.owner
                && Math.abs(incoming.security -
                existing.security) >= 4;
    }

    // Host selection

    private static int choose(
            Job incoming,
            Machine[] hosts,
            Policy policy,
            int time,
            double error) {

        int best = -1;
        double bestScore = Double.POSITIVE_INFINITY;

        int activeHosts = 0;
        int totalJobs = 0;

        for (Machine host : hosts) {

            if (!host.jobs.isEmpty()) {
                activeHosts++;
            }

            totalJobs += host.jobs.size();
        }

        double averageLoad = activeHosts == 0 ? 0 :
                (double) totalJobs /
                        (activeHosts * CAPACITY);

        for (int h = 0; h < hosts.length; h++) {

            List<Job> jobs = hosts[h].jobs;

            // Capacity constraint

            if (jobs.size() >= CAPACITY) {
                continue;
            }

            // Security constraint

            if (jobs.stream().anyMatch(
                    j -> risky(incoming, j))) {
                continue;
            }

            double score;

            if (policy == Policy.SECURE_BALANCED) {

                score = jobs.size() +
                        (jobs.isEmpty() ? 0.01 : 0);

            } else {

                // Energy-aware consolidation

                score = jobs.isEmpty() ? 100 : 0;

                score +=
                        (CAPACITY - jobs.size()) * 0.1;

                if ((policy == Policy.LIFETIME_AWARE ||
                        policy == Policy.HYBRID_HASLA)
                        && !jobs.isEmpty()) {

                    int predictedEnd =
                            time + incoming.predictedDuration;

                    double gap = 0;

                    for (Job j : jobs) {

                        gap += Math.abs(
                                predictedEnd -
                                        (j.arrival +
                                                j.predictedDuration));
                    }

                    double averageGap = gap / jobs.size();

                    if (policy == Policy.LIFETIME_AWARE) {

                        score += 0.03 * averageGap;

                    } else {

                        // Hybrid HASLA algorithm

                        double confidence = 1.0 - error;

                        double utilization =
                                (jobs.size() + 1.0) /
                                        CAPACITY;

                        double lifetimeScore =
                                0.03 * confidence *
                                        averageGap;

                        double balanceWeight =
                                averageLoad > 0.75 ?
                                        2.0 : 0.5;

                        double balanceScore =
                                balanceWeight *
                                        Math.pow(utilization, 2);

                        double energyScore =
                                1.0 - utilization;

                        score += lifetimeScore
                                + balanceScore
                                + energyScore;
                    }
                }
            }

            if (score < bestScore) {

                bestScore = score;
                best = h;
            }
        }

        return best;
    }

    // Workload balance calculation
    // Lower variance indicates more uniform utilization
    // across currently active hosts.

    private static double calculateVariance(
            Machine[] hosts) {

        double total = 0;
        int active = 0;

        for (Machine host : hosts) {

            if (host.jobs.isEmpty()) continue;

            total += (double) host.jobs.size() /
                    CAPACITY;

            active++;
        }

        if (active == 0) return 0;

        double mean = total / active;
        double variance = 0;

        for (Machine host : hosts) {

            if (host.jobs.isEmpty()) continue;

            double utilization =
                    (double) host.jobs.size() /
                            CAPACITY;

            variance += Math.pow(
                    utilization - mean, 2);
        }

        return variance / active;
    }

    // Simulation

    private static Result run(
            List<Job> workload,
            Policy policy,
            double error) {

        Machine[] hosts = new Machine[HOSTS];

        for (int i = 0; i < hosts.length; i++) {
            hosts[i] = new Machine();
        }

        int requested = 0;
        int accepted = 0;
        int exposed = 0;
        int attackerPlaced = 0;

        double energy = 0;
        double hostMinutes = 0;
        double varianceSum = 0;

        int activeMinutes = 0;
        int next = 0;

        for (int time = 0; time < HORIZON; time++) {

            final int now = time;

            // Remove completed VMs

            for (Machine host : hosts) {

                host.jobs.removeIf(
                        j -> j.departure <= now);
            }

            // Process incoming VMs

            while (next < workload.size()
                    && workload.get(next).arrival == time) {

                Job job = workload.get(next++);

                requested++;

                int chosen = choose(
                        job, hosts, policy, time, error);

                if (chosen < 0) continue;

                List<Job> residents =
                        hosts[chosen].jobs;

                if (job.attacker) {

                    attackerPlaced++;

                    if (residents.stream().anyMatch(
                            j -> !j.attacker &&
                                    risky(job, j))) {

                        exposed++;
                    }
                }

                residents.add(job);
                accepted++;
            }

            int on = 0;

            // Calculate energy consumption

            for (Machine host : hosts) {

                if (host.jobs.isEmpty()) continue;

                on++;

                double utilization =
                        (double) host.jobs.size() /
                                CAPACITY;

                energy +=
                        (P_MAX *
                                (IDLE_FRACTION +
                                        (1 - IDLE_FRACTION)
                                                * utilization))
                                / 60.0;
            }

            hostMinutes += on;

            // Calculate workload variance

            if (on > 0) {

                varianceSum += calculateVariance(hosts);
                activeMinutes++;
            }
        }

        double acceptance = requested == 0 ? 0 :
                (double) accepted / requested;

        double rejection = requested == 0 ? 0 :
                (double) (requested - accepted) /
                        requested;

        double exposure = attackerPlaced == 0 ? 0 :
                (double) exposed / attackerPlaced;

        double energyPerVM = accepted == 0 ?
                Double.NaN : energy / accepted;

        double loadVariance = activeMinutes == 0 ? 0 :
                varianceSum / activeMinutes;

        return new Result(
                energy,
                exposure,
                acceptance,
                hostMinutes / HORIZON,
                loadVariance,
                rejection,
                energyPerVM
        );
    }

    // Sample standard deviation

    private static double standardDeviation(
            double[] values) {

        if (values.length < 2) return 0;

        double mean = Arrays.stream(values)
                .average().orElse(0);

        double sum = 0;

        for (double value : values) {

            sum += Math.pow(value - mean, 2);
        }

        return Math.sqrt(
                sum / (values.length - 1));
    }

    public static void main(String[] args) {

        DefaultCategoryDataset energy =
                new DefaultCategoryDataset();

        DefaultCategoryDataset hosts =
                new DefaultCategoryDataset();

        DefaultCategoryDataset security =
                new DefaultCategoryDataset();

        DefaultCategoryDataset acceptance =
                new DefaultCategoryDataset();

        DefaultCategoryDataset savings =
                new DefaultCategoryDataset();

        DefaultCategoryDataset balance =
                new DefaultCategoryDataset();

        DefaultCategoryDataset rejection =
                new DefaultCategoryDataset();

        DefaultCategoryDataset energyPerVM =
                new DefaultCategoryDataset();

        DefaultCategoryDataset deviation =
                new DefaultCategoryDataset();

        System.out.println(
                "HYBRID HASLA EXTENDED EXPERIMENT");

        System.out.println(
                "Hosts: 30 | Capacity: 8 | Seeds: 30");

        System.out.println(
                "Workloads: 240, 360, 480 VMs");

        System.out.println(
                "Prediction errors: 0%, 25%, 50%");

        System.out.println(
                "Abstract simulation; not exact IEEE replication");

        System.out.println(
                "Energy measured within 240-minute horizon");

        System.out.println(
                "policy,workload,error,energy_Wh," +
                        "exposure,acceptance,avg_hosts," +
                        "load_variance,rejection," +
                        "energy_per_VM,energy_SD,savings_pct");

        for (int jobCount : WORKLOADS) {

            for (double error : ERRORS) {

                double baselineEnergy = 0;

                for (Policy policy : Policy.values()) {

                    double e = 0;
                    double x = 0;
                    double a = 0;
                    double h = 0;
                    double b = 0;
                    double r = 0;
                    double ep = 0;

                    int validEnergyPerVM = 0;

                    double[] energyTrials =
                            new double[REPEATS];

                    for (int trial = 0;
                         trial < REPEATS; trial++) {

                        List<Job> jobs = workload(
                                20261114L + trial,
                                error,
                                jobCount
                        );

                        Result result = run(
                                jobs, policy, error);

                        e += result.energyWh;
                        x += result.exposure;
                        a += result.acceptance;
                        h += result.avgHosts;
                        b += result.loadVariance;
                        r += result.rejection;

                        if (Double.isFinite(
                                result.energyPerVM)) {

                            ep += result.energyPerVM;
                            validEnergyPerVM++;
                        }

                        energyTrials[trial] =
                                result.energyWh;
                    }

                    double avgEnergy = e / REPEATS;
                    double avgExposure = x / REPEATS;
                    double avgAcceptance = a / REPEATS;
                    double avgHosts = h / REPEATS;
                    double avgBalance = b / REPEATS;
                    double avgRejection = r / REPEATS;

                    double avgEnergyPerVM =
                            validEnergyPerVM == 0 ?
                                    Double.NaN :
                                    ep / validEnergyPerVM;

                    double sd = standardDeviation(
                            energyTrials);

                    if (policy ==
                            Policy.SECURE_BEST_FIT) {

                        baselineEnergy = avgEnergy;
                    }

                    double saving = baselineEnergy == 0 ?
                            0 : (baselineEnergy - avgEnergy)
                            / baselineEnergy * 100;

                    System.out.printf(
                            Locale.ROOT,
                            "%s,%d,%.2f,%.2f,%.4f," +
                                    "%.4f,%.2f,%.6f,%.4f," +
                                    "%.2f,%.2f,%.2f%n",
                            policy,
                            jobCount,
                            error,
                            avgEnergy,
                            avgExposure,
                            avgAcceptance,
                            avgHosts,
                            avgBalance,
                            avgRejection,
                            avgEnergyPerVM,
                            sd,
                            saving
                    );

                    String label = policy.name();

                    String scenario =
                            jobCount + " VMs / " +
                                    (int) (error * 100) +
                                    "% Error";

                    energy.addValue(
                            avgEnergy, scenario, label);

                    hosts.addValue(
                            avgHosts, scenario, label);

                    security.addValue(
                            avgExposure * 100,
                            scenario, label);

                    acceptance.addValue(
                            avgAcceptance * 100,
                            scenario, label);

                    savings.addValue(
                            saving, scenario, label);

                    balance.addValue(
                            avgBalance, scenario, label);

                    rejection.addValue(
                            avgRejection * 100,
                            scenario, label);

                    energyPerVM.addValue(
                            avgEnergyPerVM,
                            scenario, label);

                    deviation.addValue(
                            sd, scenario, label);
                }
            }
        }

        // Automatic graph generation

        GraphGenerator.generate(
                energy,
                "Energy Consumption Comparison",
                "Energy (Wh)",
                "energy.png");

        GraphGenerator.generate(
                hosts,
                "Average Active Hosts",
                "Number of Hosts",
                "hosts.png");

        GraphGenerator.generate(
                security,
                "Security Exposure Comparison",
                "Exposure (%)",
                "security.png");

        GraphGenerator.generate(
                acceptance,
                "VM Acceptance Comparison",
                "Acceptance (%)",
                "acceptance.png");

        GraphGenerator.generate(
                savings,
                "Energy Savings Comparison",
                "Energy Savings (%)",
                "savings.png");

        GraphGenerator.generate(
                balance,
                "Workload Balance Comparison",
                "Utilization Variance",
                "balance.png");

        GraphGenerator.generate(
                rejection,
                "VM Rejection Comparison",
                "Rejection (%)",
                "rejection.png");

        GraphGenerator.generate(
                energyPerVM,
                "Energy per Accepted VM",
                "Energy (Wh/VM)",
                "energy_per_vm.png");

        GraphGenerator.generate(
                deviation,
                "Energy Standard Deviation",
                "Standard Deviation (Wh)",
                "deviation.png");

        System.out.println(
                "All 1350 simulation trials completed.");

        System.out.println(
                "All nine graphs saved in graphs folder.");
    }
}
