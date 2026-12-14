// One parsed line from the access log.
public class LogEntry {
    public String ip;
    public String time;      // raw timestamp text from the log
    public long epochSecond; // same time as a number, for time-window checks
    public int hour;         // 0-23, -1 if the timestamp could not be read
    public String method;    // GET, POST, ...
    public String path;      // requested page, query string removed
    public int status;       // 200, 404, 500, ...
    public long bytes;       // size of the response
    public String userAgent;

    public LogEntry(String ip, String time, long epochSecond, int hour, String method,
                    String path, int status, long bytes, String userAgent) {
        this.ip = ip;
        this.time = time;
        this.epochSecond = epochSecond;
        this.hour = hour;
        this.method = method;
        this.path = path;
        this.status = status;
        this.bytes = bytes;
        this.userAgent = userAgent;
    }

    public boolean isError() {
        return status >= 400;
    }

    // Failed in the sense of "probably not a normal visitor":
    // wrong password, forbidden page, or a page that does not exist.
    public boolean isFailed() {
        return status == 401 || status == 403 || status == 404;
    }
}
