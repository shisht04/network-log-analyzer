import java.io.File;
import java.io.RandomAccessFile;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

// Usage:
//   java -cp out Main                    analyze sample/access.log
//   java -cp out Main mylog.log          analyze a different log (also .log.gz)
//   java -cp out Main --export           also write report.csv + blocklist.txt
//   java -cp out Main --server           start the API on port 8080
//   java -cp out Main --watch mylog.log  keep watching the file, alert on new attacks
public class Main {

    public static void main(String[] args) throws Exception {
        boolean serverMode = false;
        boolean watchMode = false;
        boolean export = false;
        String fileName = "sample/access.log";

        for (String arg : args) {
            switch (arg) {
                case "--server" -> serverMode = true;
                case "--watch" -> watchMode = true;
                case "--export" -> export = true;
                default -> fileName = arg;
            }
        }

        if (watchMode) {
            watch(fileName);
            return;
        }

        LogParser parser = new LogParser();
        List<LogEntry> entries = parser.parseFile(fileName);

        Analyzer analyzer = new Analyzer();
        analyzer.analyze(entries);

        if (serverMode) {
            System.out.println("Loaded " + entries.size() + " requests from " + fileName);
            new ApiServer(analyzer, parser.skippedLines).start(8080);
        } else {
            printReport(fileName, analyzer, parser.skippedLines);
            if (export) {
                ReportWriter.writeExports(analyzer);
            }
        }
    }

    private static void printReport(String fileName, Analyzer a, int skipped) {
        System.out.println("Log file: " + fileName);
        System.out.println("----------------------------------------");
        System.out.println("Total requests : " + a.totalRequests);
        System.out.println("Unique IPs     : " + a.uniqueIps());
        System.out.println("Errors (4xx/5xx): " + a.errorCount
            + " (" + String.format("%.1f", a.errorRate()) + "%)");
        System.out.println("Data sent      : " + (a.totalBytes / 1024) + " KB");
        System.out.println("Busiest hour   : " + a.busiestHour() + ":00");
        if (skipped > 0) {
            System.out.println("Skipped lines  : " + skipped + " (did not match the log format)");
        }

        System.out.println("\nTop IPs:");
        for (Map.Entry<String, Integer> e : a.topIps(5)) {
            System.out.println("  " + e.getKey() + "  " + e.getValue() + " requests");
        }

        System.out.println("\nTop pages:");
        for (Map.Entry<String, Integer> e : a.topPages(5)) {
            System.out.println("  " + e.getKey() + "  " + e.getValue() + " hits");
        }

        System.out.println("\nStatus codes:");
        for (Map.Entry<Integer, Integer> e : a.statusCount.entrySet()) {
            System.out.println("  " + e.getKey() + "  " + e.getValue());
        }

        List<ThreatReport> suspicious = a.suspiciousIps();
        System.out.println("\nSuspicious IPs:");
        if (suspicious.isEmpty()) {
            System.out.println("  none");
        }
        for (ThreatReport threat : suspicious) {
            System.out.println("  " + threat.ip + "  score " + threat.score
                + " (" + threat.level() + ")");
            for (String reason : threat.reasons) {
                System.out.println("      - " + reason);
            }
        }
    }

    // Live mode, like tail -f: load what is already in the file, then
    // keep checking for new lines and print an alert the moment an IP
    // crosses the suspicious score. Ctrl+C to stop.
    private static void watch(String fileName) throws Exception {
        if (fileName.endsWith(".gz")) {
            System.out.println("Watch mode needs a plain .log file, not .gz");
            return;
        }

        LogParser parser = new LogParser();
        Analyzer analyzer = new Analyzer();
        analyzer.analyze(parser.parseFile(fileName));

        Set<String> alreadyAlerted = new HashSet<>();
        for (ThreatReport threat : analyzer.suspiciousIps()) {
            alreadyAlerted.add(threat.ip);
        }

        File file = new File(fileName);
        long position = file.length();
        System.out.println("Loaded " + analyzer.totalRequests + " requests from " + fileName);
        System.out.println("Watching for new activity... (Ctrl+C to stop)");

        while (true) {
            Thread.sleep(1000);
            if (file.length() < position) {
                position = 0; // log was rotated or cleared, start again
            }
            if (file.length() == position) {
                continue;
            }

            List<LogEntry> fresh = new ArrayList<>();
            try (RandomAccessFile reader = new RandomAccessFile(file, "r")) {
                reader.seek(position);
                String line;
                while ((line = reader.readLine()) != null) {
                    LogEntry entry = parser.parseLine(line);
                    if (entry != null) {
                        fresh.add(entry);
                    }
                }
                position = reader.getFilePointer();
            }
            analyzer.analyze(fresh);

            for (ThreatReport threat : analyzer.suspiciousIps()) {
                if (alreadyAlerted.add(threat.ip)) {
                    System.out.println("\nALERT: " + threat.ip + "  score " + threat.score
                        + " (" + threat.level() + ")");
                    for (String reason : threat.reasons) {
                        System.out.println("    - " + reason);
                    }
                }
            }
        }
    }
}
