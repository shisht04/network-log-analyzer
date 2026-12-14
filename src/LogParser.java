import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;

// Parses Apache/Nginx access log lines. Two formats are supported:
// combined (with referer and user agent) and the older common format
// (without them). Example combined line:
// 192.168.1.10 - - [12/Dec/2026:10:15:32 +0530] "GET /home HTTP/1.1" 200 4312 "-" "Mozilla/5.0"
public class LogParser {

    private static final Pattern COMBINED = Pattern.compile(
        "^(\\S+) \\S+ \\S+ \\[([^\\]]+)\\] \"(\\S+) ([^\"]*?) HTTP/[^\"]*\" (\\d{3}) (\\S+) \"[^\"]*\" \"([^\"]*)\"");

    private static final Pattern COMMON = Pattern.compile(
        "^(\\S+) \\S+ \\S+ \\[([^\\]]+)\\] \"(\\S+) ([^\"]*?) HTTP/[^\"]*\" (\\d{3}) (\\S+)$");

    private static final DateTimeFormatter TIME_FORMAT =
        DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss Z", Locale.ENGLISH);

    public int skippedLines = 0;

    public List<LogEntry> parseFile(String fileName) throws IOException {
        InputStream in = new FileInputStream(fileName);
        // Servers usually rotate old logs into .gz files, so support those too.
        if (fileName.endsWith(".gz")) {
            in = new GZIPInputStream(in);
        }
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(in, StandardCharsets.UTF_8))) {
            return parse(reader);
        }
    }

    // Used by the API, where the log text comes in the request body.
    public List<LogEntry> parseText(String text) {
        try {
            return parse(new BufferedReader(new StringReader(text)));
        } catch (IOException e) {
            return new ArrayList<>(); // StringReader does not really throw
        }
    }

    private List<LogEntry> parse(BufferedReader reader) throws IOException {
        List<LogEntry> entries = new ArrayList<>();
        String line;
        while ((line = reader.readLine()) != null) {
            if (line.trim().isEmpty()) {
                continue;
            }
            LogEntry entry = parseLine(line);
            if (entry == null) {
                skippedLines++;
            } else {
                entries.add(entry);
            }
        }
        return entries;
    }

    // Public because watch mode feeds new lines in one at a time.
    public LogEntry parseLine(String line) {
        Matcher m = COMBINED.matcher(line);
        String userAgent;
        if (m.matches()) {
            userAgent = m.group(7);
        } else {
            m = COMMON.matcher(line);
            if (!m.matches()) {
                return null;
            }
            userAgent = "unknown";
        }

        String ip = m.group(1);
        String time = m.group(2);
        String method = m.group(3);
        String path = m.group(4);
        int status = Integer.parseInt(m.group(5));

        // bytes can be "-" when nothing was sent back
        long bytes = 0;
        if (!m.group(6).equals("-")) {
            bytes = Long.parseLong(m.group(6));
        }

        // /search?q=java and /search?q=python should count as the same page
        int q = path.indexOf('?');
        if (q != -1) {
            path = path.substring(0, q);
        }

        int hour = -1;
        long epochSecond = 0;
        try {
            OffsetDateTime parsed = OffsetDateTime.parse(time, TIME_FORMAT);
            hour = parsed.getHour();
            epochSecond = parsed.toEpochSecond();
        } catch (Exception e) {
            // keep the entry, it just will not count in hour/window stats
        }

        return new LogEntry(ip, time, epochSecond, hour, method, path, status, bytes, userAgent);
    }
}
