
package org.example;

import org.jfree.chart.ChartFactory;
import org.jfree.chart.ChartUtils;
import org.jfree.chart.ChartFrame;
import org.jfree.chart.JFreeChart;
import org.jfree.data.category.DefaultCategoryDataset;
import java.io.File;

public class GraphGenerator {

    public static void generate(
            DefaultCategoryDataset dataset,
            String title, String yAxis, String filename) {

        JFreeChart chart = ChartFactory.createBarChart(
                title, "Algorithm", yAxis, dataset);

        try {
            new File("graphs").mkdirs();

            ChartUtils.saveChartAsPNG(
                    new File("graphs/" + filename),
                    chart, 1200, 700);

            ChartFrame frame = new ChartFrame(title, chart);
            frame.pack();
            frame.setVisible(true);

        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
