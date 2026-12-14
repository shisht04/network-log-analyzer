import java.util.ArrayList;
import java.util.List;

// The verdict for one IP: a score plus the reasons behind it, so the
// report explains itself instead of just printing a number.
public class ThreatReport {
    public String ip;
    public int score = 0;
    public List<String> reasons = new ArrayList<>();

    public ThreatReport(String ip) {
        this.ip = ip;
    }

    public void add(int points, String reason) {
        score += points;
        reasons.add(reason);
    }

    public String level() {
        if (score >= 70) return "High";
        if (score >= 40) return "Medium";
        return "Low";
    }
}
