import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

// Does all the counting, then scores every IP with a few simple rules.
// Most student log analyzers stop at "top IPs and status codes". The
// scoring is the part that makes this one useful: it says which IPs
// look like attackers and why.
public class Analyzer {

    // An IP needs at least this score to be reported as suspicious.
    public static final int SUSPICIOUS_SCORE = 40;

    public int totalRequests = 0;
    public long totalBytes = 0;
    public int errorCount = 0;

    public Map<String, Integer> pageCount = new HashMap<>();
    public Map<String, Integer> methodCount = new HashMap<>();
    public Map<Integer, Integer> statusCount = new HashMap<>();
    public Map<Integer, Integer> hourCount = new HashMap<>();
    public Map<String, IpStats> statsByIp = new HashMap<>();

    public void analyze(List<LogEntry> entries) {
        for (LogEntry e : entries) {
            totalRequests++;
            totalBytes += e.bytes;

            add(pageCount, e.path);
            add(methodCount, e.method);
            add(statusCount, e.status);
            if (e.hour != -1) {
                add(hourCount, e.hour);
            }
            if (e.isError()) {
                errorCount++;
            }

            IpStats stats = statsByIp.get(e.ip);
            if (stats == null) {
                stats = new IpStats(e.ip);
                statsByIp.put(e.ip, stats);
            }
            stats.record(e);
        }
    }

    private <K> void add(Map<K, Integer> map, K key) {
        map.put(key, map.getOrDefault(key, 0) + 1);
    }

    public int uniqueIps() {
        return statsByIp.size();
    }

    public double errorRate() {
        if (totalRequests == 0) {
            return 0;
        }
        return errorCount * 100.0 / totalRequests;
    }

    public int busiestHour() {
        int bestHour = -1;
        int bestCount = 0;
        for (Map.Entry<Integer, Integer> entry : hourCount.entrySet()) {
            if (entry.getValue() > bestCount) {
                bestCount = entry.getValue();
                bestHour = entry.getKey();
            }
        }
        return bestHour;
    }

    // The detection rules. The points are my own rough weighting:
    // behaviour that is hard to explain innocently (password guessing,
    // scanning) scores more than weak signals (using curl).
    public ThreatReport threatFor(IpStats s) {
        ThreatReport report = new ThreatReport(s.ip);

        int failedIn5Min = s.maxFailedInWindow(5 * 60);
        if (failedIn5Min >= 8) {
            report.add(40, failedIn5Min
                + " failed requests within 5 minutes (possible password guessing)");
        }
        if (s.missingPages.size() >= 8) {
            report.add(30, "asked for " + s.missingPages.size()
                + " different pages that do not exist (scanning)");
        }
        if (s.sensitiveHits > 0) {
            report.add(Math.min(30, s.sensitiveHits * 10),
                "tried to open sensitive paths " + s.sensitiveHits + " time(s)");
        }
        if (s.peakRequestsPerMinute() >= 30) {
            report.add(20, "reached " + s.peakRequestsPerMinute()
                + " requests in one minute");
        }
        if (s.failed >= 10) {
            report.add(15, s.failed + " failed requests in total");
        }
        if (s.scriptedAgent != null) {
            report.add(15, "used a scripted user agent (" + s.scriptedAgent + ")");
        }
        return report;
    }

    // Only the IPs that crossed the score limit, worst first.
    public List<ThreatReport> suspiciousIps() {
        List<ThreatReport> list = new ArrayList<>();
        for (IpStats stats : statsByIp.values()) {
            ThreatReport report = threatFor(stats);
            if (report.score >= SUSPICIOUS_SCORE) {
                list.add(report);
            }
        }
        Collections.sort(list, (a, b) -> b.score - a.score);
        return list;
    }

    public List<Map.Entry<String, Integer>> topIps(int n) {
        Map<String, Integer> counts = new HashMap<>();
        for (IpStats stats : statsByIp.values()) {
            counts.put(stats.ip, stats.requests);
        }
        return top(counts, n);
    }

    public List<Map.Entry<String, Integer>> topPages(int n) {
        return top(pageCount, n);
    }

    private List<Map.Entry<String, Integer>> top(Map<String, Integer> map, int n) {
        List<Map.Entry<String, Integer>> list = new ArrayList<>(map.entrySet());
        Collections.sort(list, (a, b) -> b.getValue() - a.getValue());
        if (list.size() > n) {
            return list.subList(0, n);
        }
        return list;
    }
}
