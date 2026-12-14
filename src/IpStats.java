import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

// Everything we know about one IP address. The Analyzer keeps one of
// these per IP in a HashMap and updates it for every request.
public class IpStats {

    // Paths a normal visitor never asks for. Asking for them usually
    // means someone is probing the server for weak spots.
    private static final String[] SENSITIVE_PATHS = {
        "/.env", "/.git", "/.aws", "/wp-admin", "/wp-login", "/phpmyadmin",
        "/admin", "/backup", "/config", "/server-status"
    };

    // Tools people use to script requests or scan servers. Browsers
    // never send these names.
    private static final String[] SCRIPTED_AGENTS = {
        "curl", "wget", "python-requests", "sqlmap", "nikto", "nmap",
        "masscan", "zgrab"
    };

    public String ip;
    public int requests = 0;
    public int errors = 0;
    public int failed = 0;
    public long bytes = 0;
    public int sensitiveHits = 0;
    public String firstSeen = "";
    public String lastSeen = "";
    public String scriptedAgent = null; // name found, if any

    public Set<String> pages = new HashSet<>();
    public Set<String> missingPages = new HashSet<>(); // distinct 404 paths

    private List<Long> requestTimes = new ArrayList<>();
    private List<Long> failedTimes = new ArrayList<>();

    public IpStats(String ip) {
        this.ip = ip;
    }

    public void record(LogEntry e) {
        requests++;
        bytes += e.bytes;
        pages.add(e.path);

        if (firstSeen.isEmpty()) {
            firstSeen = e.time;
        }
        lastSeen = e.time;

        if (e.epochSecond > 0) {
            requestTimes.add(e.epochSecond);
        }
        if (e.isError()) {
            errors++;
        }
        if (e.isFailed()) {
            failed++;
            if (e.epochSecond > 0) {
                failedTimes.add(e.epochSecond);
            }
        }
        if (e.status == 404) {
            missingPages.add(e.path);
        }
        for (String sensitive : SENSITIVE_PATHS) {
            if (e.path.startsWith(sensitive)) {
                sensitiveHits++;
                break;
            }
        }
        if (scriptedAgent == null) {
            String agent = e.userAgent.toLowerCase();
            for (String tool : SCRIPTED_AGENTS) {
                if (agent.contains(tool)) {
                    scriptedAgent = tool;
                    break;
                }
            }
        }
    }

    // Most failed requests inside any window of the given size.
    // 16 failures spread over a day is nothing, 16 in five minutes
    // is someone guessing passwords. Two pointers over the sorted times.
    public int maxFailedInWindow(int windowSeconds) {
        return maxInWindow(failedTimes, windowSeconds);
    }

    // Fastest request rate this IP ever reached, per minute.
    public int peakRequestsPerMinute() {
        return maxInWindow(requestTimes, 60);
    }

    private int maxInWindow(List<Long> times, int windowSeconds) {
        if (times.isEmpty()) {
            return 0;
        }
        List<Long> sorted = new ArrayList<>(times);
        Collections.sort(sorted);
        int best = 1;
        int left = 0;
        for (int right = 0; right < sorted.size(); right++) {
            while (sorted.get(right) - sorted.get(left) > windowSeconds) {
                left++;
            }
            best = Math.max(best, right - left + 1);
        }
        return best;
    }
}
