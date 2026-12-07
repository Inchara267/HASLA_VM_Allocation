
package org.example;

import org.jfree.chart.*;
import org.jfree.chart.plot.PlotOrientation;
import org.jfree.data.category.DefaultCategoryDataset;
import org.jfree.data.xy.XYSeries;
import org.jfree.data.xy.XYSeriesCollection;

import javax.swing.*;
import java.awt.Color;
import java.io.*;
import java.nio.file.*;
import java.util.*;

public class HaslaPaperGraphs {

    static String[] policies = {
            "SALAEC_ADAPTED",
            "SALAEC_B_ADAPTED",
            "SPALAEC_ADAPTED",
            "LIFETIME",
            "FIXED_CONFIDENCE",
            "FEEDBACK"
    };

    static String[] labels = {
            "SALAEC",
            "SALAEC-B",
            "SPALAEC",
            "Lifetime",
            "Fixed",
            "HASLA"
    };

    public static void main(String[] args) throws Exception {

        Files.createDirectories(Path.of("paper_graphs"));

        energyGraph(
                "summary(5).csv",
                "Synthetic Workloads",
                "synthetic_energy.png"
        );

        energyGraph(
                "summary(6).csv",
                "Azure Workloads",
                "azure_energy.png"
        );

        feedbackGraph("summary(4).csv");

        System.out.println(
                "All three graphs generated successfully!"
        );

        System.out.println(
                Path.of("paper_graphs").toAbsolutePath()
        );
    }

    static void energyGraph(
            String file, String title, String output
    ) throws Exception {

        Map<String, Double> sums = new HashMap<>();
        Map<String, Integer> counts = new HashMap<>();

        try (BufferedReader br =
                     new BufferedReader(new FileReader("C:/Users/veera/Downloads/vm-alloc-sim-dynamic-prototype/vm-alloc-sim/" + file))) {

            br.readLine();

            String line;

            while ((line = br.readLine()) != null) {

                if (line.isBlank()) continue;

                String[] c = line.split(",");

                String policy = c[2];
                double energy = Double.parseDouble(c[3]);

                sums.merge(policy, energy, Double::sum);
                counts.merge(policy, 1, Integer::sum);
            }
        }

        DefaultCategoryDataset dataset =
                new DefaultCategoryDataset();

        for (int i = 0; i < policies.length; i++) {

            String p = policies[i];

            double mean =
                    sums.get(p) / counts.get(p) / 1000.0;

            dataset.addValue(mean, "Energy", labels[i]);

            System.out.printf(
                    "%s - %s: %.3f kWh%n",
                    title, labels[i], mean
            );
        }

        JFreeChart chart = ChartFactory.createBarChart(
                title,
                "Allocation Algorithm",
                "Mean Estimated Energy (kWh)",
                dataset,
                PlotOrientation.VERTICAL,
                false, true, false
        );

        chart.setBackgroundPaint(Color.WHITE);

        chart.getCategoryPlot()
                .setBackgroundPaint(Color.WHITE);

        chart.getCategoryPlot()
                .setRangeGridlinePaint(Color.LIGHT_GRAY);

        chart.getCategoryPlot().getRenderer()
                .setSeriesPaint(0, new Color(31, 119, 180));

        saveAndShow(chart, output);
    }

    static void feedbackGraph(String file)
            throws Exception {

        Map<Double, Double> sums = new TreeMap<>();
        Map<Double, Integer> counts = new TreeMap<>();

        try (BufferedReader br =
                     new BufferedReader(new FileReader(file))) {

            br.readLine();

            String line;

            while ((line = br.readLine()) != null) {

                if (line.isBlank()) continue;

                String[] c = line.split(",");

                if (!c[0].equals("feedback")) continue;

                double alpha = Double.parseDouble(c[3]);

                double saving = Double.parseDouble(c[11]);

                sums.merge(alpha, saving, Double::sum);
                counts.merge(alpha, 1, Integer::sum);
            }
        }

        XYSeries series = new XYSeries("Energy Savings");

        for (double alpha : sums.keySet()) {

            double mean =
                    sums.get(alpha) / counts.get(alpha);

            series.add(alpha, mean);

            System.out.printf(
                    "Alpha %.2f: %.2f Wh%n", alpha, mean
            );
        }

        XYSeriesCollection dataset =
                new XYSeriesCollection(series);

        JFreeChart chart = ChartFactory.createXYLineChart(
                "Feedback Sensitivity",
                "Learning Rate",
                "Mean Energy Saving (Wh)",
                dataset,
                PlotOrientation.VERTICAL,
                false, true, false
        );

        chart.setBackgroundPaint(Color.WHITE);

        chart.getXYPlot().setBackgroundPaint(Color.WHITE);

        chart.getXYPlot()
                .setRangeGridlinePaint(Color.LIGHT_GRAY);

        org.jfree.chart.renderer.xy.XYLineAndShapeRenderer
                renderer =
                new org.jfree.chart.renderer.xy
                        .XYLineAndShapeRenderer(true, true);

        renderer.setSeriesPaint(
                0, new Color(31, 119, 180)
        );

        chart.getXYPlot().setRenderer(renderer);

        saveAndShow(chart, "feedback_sensitivity.png");
    }

    static void saveAndShow(
            JFreeChart chart, String filename
    ) throws Exception {

        ChartUtils.saveChartAsPNG(
                new File("paper_graphs/" + filename),
                chart, 1200, 800
        );

        SwingUtilities.invokeLater(() -> {

            JFrame frame = new JFrame(
                    chart.getTitle().getText()
            );

            frame.setContentPane(new ChartPanel(chart));

            frame.setSize(850, 550);

            frame.setDefaultCloseOperation(
                    JFrame.DISPOSE_ON_CLOSE
            );

            frame.setLocationByPlatform(true);
            frame.setVisible(true);
        });
    }
}
