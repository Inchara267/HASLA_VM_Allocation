package org.example;

import java.util.List;

/**
 * Performance metrics from Sane et al., IEEE Access 2024, Section III-A-2.
 */
public class PerformanceMetrics {

    /**
     * Workload balance Wb(γ) — Equation 7.
     * selectionCounts: for each host k, how many times it was selected (λ_k)
     * during the allocation run. Only hosts that exist should be included
     * (a host selected 0 times still contributes exp(0) = 1).
     */
    public static double workloadBalance(List<Integer> selectionCounts) {
        double sum = 0.0;
        for (int lambda : selectionCounts) {
            sum += Math.exp(-(lambda / 10.0));
        }
        return sum;
    }

    /**
     * Usable Hosts Uh(γ) — Equation 8, as a percentage.
     * selectedHostCount: number of DISTINCT hosts actually used (α_γ)
     * totalHostCount: total hosts available in the datacenter (N)
     */
    public static double usableHosts(int selectedHostCount, int totalHostCount) {
        if (totalHostCount == 0) return 0.0;
        return ((double) selectedHostCount / totalHostCount) * 100.0;
    }

    /**
     * Power consumption P(γ) — Equation 9.
     * cpuUtilizations: for each host k, its actual CPU utilization proportion
     * R_k_γ, as a value in [0, 1]. Only running/used hosts should be included
     * (an off host consumes no power and is simply left out of the list).
     * pMax: maximum power a host can draw (Pmax).
     */
    public static double powerConsumption(List<Double> cpuUtilizations, double pMax) {
        double sum = 0.0;
        for (double rk : cpuUtilizations) {
            sum += (0.70 * pMax) + (0.30 * pMax * rk);
        }
        return sum;
    }

    /**
     * Gain function G_X — Equation 10.
     * Percentage gain of algorithm 1 over algorithm 2 for factor X.
     * xA1: value of factor X under algorithm A1
     * xA2: value of factor X under algorithm A2
     */
    public static double gain(double xA1, double xA2) {
        if (xA1 == 0.0) return 0.0; // avoid divide-by-zero; undefined gain when baseline is 0
        return ((xA1 - xA2) / xA1) * 100.0;
    }
}