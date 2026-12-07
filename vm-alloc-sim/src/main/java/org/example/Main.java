package org.example;

public class Main {
    public static void main(String[] args) {
        ((ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger(ch.qos.logback.classic.Logger.ROOT_LOGGER_NAME)).setLevel(ch.qos.logback.classic.Level.WARN);

        long start = System.currentTimeMillis();

        ExperimentRunner.runFullSweep(ExperimentRunner.SALAEC, "SALAEC");
        ExperimentRunner.runFullSweep(ExperimentRunner.SALAEC_B, "SALAEC-B");
        ExperimentRunner.runFullSweep(ExperimentRunner.SPALAEC, "SPALAEC");
        ExperimentRunner.runFullSweep(ExperimentRunner.PSSF_LEAST, "PSSF-LEAST");
        ExperimentRunner.runFullSweep(ExperimentRunner.PSSF_BALANCED, "PSSF-Balanced");

        ExperimentRunner.runFullSweep(ExperimentRunner.TIME_AWARE, "PROPOSED-TimeAware");

        long end = System.currentTimeMillis();
        System.out.println();
        System.out.println("Total time: " + (end - start) + " ms for 66,000 trials");
    }
}