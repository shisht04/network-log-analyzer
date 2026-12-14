import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

// Small HTTP API on top of the analyzer. I used the HttpServer class that
// comes with the JDK itself, so the project runs with plain javac and java,
// no Spring or other library to download.
//
//   GET  /              dashboard page
//   GET  /api/summary   totals for the log file loaded at startup
//   GET  /api/top-ips   most active IPs
//   GET  /api/pages     most visited pages
//   GET  /api/status    status code counts
//   GET  /api/suspicious  flagged IPs with score and reasons
//   GET  /api/ip?ip=1.2.3.4   everything known about one IP
//   GET  /api/report.csv  per-IP report as a CSV download
//   POST /api/analyze   send log text in the body, get a summary back
public class ApiServer {

    private final Analyzer analyzer;
    private final int skippedLines;

    public ApiServer(Analyzer analyzer, int skippedLines) {
        this.analyzer = analyzer;
        this.skippedLines = skippedLines;
    }

    public void start(int port) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);

        server.createContext("/", exchange -> {
            if (!exchange.getRequestURI().getPath().equals("/")) {
                send(exchange, 404, "text/plain", "Not found");
                return;
            }
            send(exchange, 200, "text/html", dashboardPage());
        });

        server.createContext("/api/summary", exchange ->
            send(exchange, 200, "application/json", summaryJson(analyzer, skippedLines)));

        server.createContext("/api/top-ips", exchange ->
            send(exchange, 200, "application/json", listJson("ip", analyzer.topIps(10))));

        server.createContext("/api/pages", exchange ->
            send(exchange, 200, "application/json", listJson("page", analyzer.topPages(10))));

        server.createContext("/api/status", exchange -> {
            StringBuilder json = new StringBuilder("{");
            boolean first = true;
            for (Map.Entry<Integer, Integer> e : analyzer.statusCount.entrySet()) {
                if (!first) json.append(", ");
                first = false;
                json.append("\"").append(e.getKey()).append("\": ").append(e.getValue());
            }
            json.append("}");
            send(exchange, 200, "application/json", json.toString());
        });

        server.createContext("/api/suspicious", exchange -> {
            StringBuilder json = new StringBuilder("[");
            List<ThreatReport> list = analyzer.suspiciousIps();
            for (int i = 0; i < list.size(); i++) {
                if (i > 0) json.append(", ");
                json.append(threatJson(list.get(i)));
            }
            json.append("]");
            send(exchange, 200, "application/json", json.toString());
        });

        server.createContext("/api/ip", exchange -> {
            String query = exchange.getRequestURI().getRawQuery();
            String ip = null;
            if (query != null) {
                for (String part : query.split("&")) {
                    if (part.startsWith("ip=")) {
                        ip = part.substring(3);
                    }
                }
            }
            IpStats stats = (ip == null) ? null : analyzer.statsByIp.get(ip);
            if (stats == null) {
                send(exchange, 404, "application/json", "{\"error\": \"IP not found in log\"}");
                return;
            }
            ThreatReport threat = analyzer.threatFor(stats);
            String json = "{"
                + "\"ip\": \"" + stats.ip + "\", "
                + "\"requests\": " + stats.requests + ", "
                + "\"failedRequests\": " + stats.failed + ", "
                + "\"errors\": " + stats.errors + ", "
                + "\"bytesSent\": " + stats.bytes + ", "
                + "\"distinctPages\": " + stats.pages.size() + ", "
                + "\"firstSeen\": \"" + stats.firstSeen + "\", "
                + "\"lastSeen\": \"" + stats.lastSeen + "\", "
                + "\"threatScore\": " + threat.score + ", "
                + "\"reasons\": " + reasonsJson(threat)
                + "}";
            send(exchange, 200, "application/json", json);
        });

        server.createContext("/api/report.csv", exchange ->
            send(exchange, 200, "text/csv", ReportWriter.csvText(analyzer)));

        server.createContext("/api/analyze", exchange -> {
            if (!exchange.getRequestMethod().equalsIgnoreCase("POST")) {
                send(exchange, 405, "text/plain", "Use POST and send the log text in the body");
                return;
            }
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            LogParser parser = new LogParser();
            Analyzer fresh = new Analyzer();
            fresh.analyze(parser.parseText(body));
            send(exchange, 200, "application/json", summaryJson(fresh, parser.skippedLines));
        });

        server.start();
        System.out.println("Server running at http://localhost:" + port);
        System.out.println("Try http://localhost:" + port + "/api/summary");
    }

    private String summaryJson(Analyzer a, int skipped) {
        StringBuilder json = new StringBuilder();
        json.append("{\n");
        json.append("  \"totalRequests\": ").append(a.totalRequests).append(",\n");
        json.append("  \"uniqueIps\": ").append(a.uniqueIps()).append(",\n");
        json.append("  \"errorCount\": ").append(a.errorCount).append(",\n");
        json.append("  \"errorRatePercent\": ").append(String.format("%.1f", a.errorRate())).append(",\n");
        json.append("  \"totalBytes\": ").append(a.totalBytes).append(",\n");
        json.append("  \"busiestHour\": ").append(a.busiestHour()).append(",\n");
        json.append("  \"skippedLines\": ").append(skipped).append(",\n");
        json.append("  \"suspiciousIps\": [");
        List<ThreatReport> suspicious = a.suspiciousIps();
        for (int i = 0; i < suspicious.size(); i++) {
            if (i > 0) json.append(", ");
            json.append(threatJson(suspicious.get(i)));
        }
        json.append("]\n}");
        return json.toString();
    }

    private String listJson(String keyName, List<Map.Entry<String, Integer>> list) {
        StringBuilder json = new StringBuilder("[");
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) json.append(", ");
            json.append("{\"").append(keyName).append("\": \"").append(escape(list.get(i).getKey()))
                .append("\", \"count\": ").append(list.get(i).getValue()).append("}");
        }
        json.append("]");
        return json.toString();
    }

    private String threatJson(ThreatReport threat) {
        return "{\"ip\": \"" + threat.ip + "\", \"score\": " + threat.score
            + ", \"level\": \"" + threat.level() + "\", \"reasons\": "
            + reasonsJson(threat) + "}";
    }

    private String reasonsJson(ThreatReport threat) {
        StringBuilder json = new StringBuilder("[");
        for (int i = 0; i < threat.reasons.size(); i++) {
            if (i > 0) json.append(", ");
            json.append("\"").append(escape(threat.reasons.get(i))).append("\"");
        }
        json.append("]");
        return json.toString();
    }

    private String escape(String text) {
        return text.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private void send(HttpExchange exchange, int code, String contentType, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType + "; charset=utf-8");
        exchange.sendResponseHeaders(code, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private String dashboardPage() {
        return """
            <!DOCTYPE html>
            <html>
            <head>
              <meta charset="utf-8">
              <title>Network Log Analyzer</title>
              <style>
                body { font-family: Arial, sans-serif; margin: 40px; color: #222; }
                table { border-collapse: collapse; margin-bottom: 24px; }
                td, th { border: 1px solid #ccc; padding: 6px 14px; text-align: left; }
                th { background: #f0f0f0; }
              </style>
            </head>
            <body>
              <h1>Network Log Analyzer</h1>
              <p id="summary">Loading...</p>
              <h3>Suspicious IPs</h3>
              <ul id="suspicious"></ul>
              <h3>Top IPs</h3>
              <table id="ips"><tr><th>IP</th><th>Requests</th></tr></table>
              <h3>Top pages</h3>
              <table id="pages"><tr><th>Page</th><th>Hits</th></tr></table>
              <script>
                fetch('/api/summary').then(r => r.json()).then(d => {
                  document.getElementById('summary').textContent =
                    d.totalRequests + ' requests from ' + d.uniqueIps + ' IPs, ' +
                    d.errorCount + ' errors (' + d.errorRatePercent + '%), busiest hour ' +
                    d.busiestHour + ':00';
                });
                function fill(id, url, key) {
                  fetch(url).then(r => r.json()).then(rows => {
                    const table = document.getElementById(id);
                    rows.forEach(row => {
                      const tr = table.insertRow();
                      tr.insertCell().textContent = row[key];
                      tr.insertCell().textContent = row.count;
                    });
                  });
                }
                fetch('/api/suspicious').then(r => r.json()).then(rows => {
                  const list = document.getElementById('suspicious');
                  if (rows.length === 0) list.innerHTML = '<li>none</li>';
                  rows.forEach(row => {
                    const li = document.createElement('li');
                    li.textContent = row.ip + ' - score ' + row.score + ' (' + row.level + '): '
                      + row.reasons.join('; ');
                    list.appendChild(li);
                  });
                });
                fill('ips', '/api/top-ips', 'ip');
                fill('pages', '/api/pages', 'page');
              </script>
            </body>
            </html>
            """;
    }
}
