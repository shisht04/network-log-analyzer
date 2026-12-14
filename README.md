# Network Log Analyzer

A Java program that reads a web server access log and answers two
questions: what happened on the server, and is anyone attacking it?

Most log analyzers stop at counting requests and status codes. This one
also scores every IP address with a few detection rules and explains
why an IP was flagged, the way a security analyst would look at a log.

I built it to practise Java outside of classroom programs: file
handling, regular expressions, HashMaps/HashSets, sliding-window logic
and making a small HTTP API.

## How it works

1. `LogParser` reads the log line by line. Each line is matched with a
   regex for the Apache/Nginx combined log format (the older common
   format works too, and so do gzipped `.log.gz` files, since servers
   rotate old logs into those). Lines that do not match are counted
   and skipped instead of crashing the run.
2. `Analyzer` keeps one `IpStats` object per IP in a HashMap: request
   count, failed requests, distinct pages, distinct missing (404)
   pages, first/last seen, bytes sent, and the timestamps needed for
   time-window checks.
3. Every IP is then scored by these rules:

   | Rule | Points |
   | ---- | ------ |
   | 8 or more failed requests within 5 minutes (password guessing) | 40 |
   | 8 or more different pages that do not exist (scanning) | 30 |
   | Trying sensitive paths like `/.env`, `/.git`, `/wp-admin` | 10 each, max 30 |
   | 30 or more requests in one minute | 20 |
   | 10 or more failed requests in total | 15 |
   | Scripted user agent (curl, sqlmap, nikto, ...) | 15 |

   An IP scoring 40 or more is reported as suspicious, with the
   reasons listed. The points are my own rough weighting: behaviour
   that is hard to explain innocently scores more than weak signals.

The 5-minute check matters. 16 failed logins spread over a day is
probably a forgetful user, 16 in five minutes is someone guessing
passwords. It is done with two pointers over the sorted failure
timestamps of each IP.

## How to run

You need JDK 17 or above. No external libraries: the API uses the
`HttpServer` class that comes with the JDK, so plain `javac` and
`java` are enough.

```
javac -d out src/*.java
java -cp out Main
```

This analyzes the sample log in `sample/access.log`. Other modes:

```
java -cp out Main path/to/your.log     analyze your own log (.log.gz works)
java -cp out Main --export             also write report.csv and blocklist.txt
java -cp out Main --server             start the API + dashboard on port 8080
java -cp out Main --watch your.log     live mode: alert when an attack starts
```

On Windows you can run `run.bat` instead, on Linux/Mac `./run.sh`,
with the same options after it.

`--export` writes two files an admin can use directly: `report.csv`
with one row per IP (open it in Excel), and `blocklist.txt` with
nginx `deny` lines for the suspicious IPs, ready to paste into a
server config.

`--watch` is like `tail -f` for security: it loads the log, then
keeps checking for new lines and prints an alert the moment an IP
crosses the suspicious score.

## API endpoints

| Endpoint | What it returns |
| -------- | --------------- |
| GET / | dashboard page |
| GET /api/summary | totals, error rate, busiest hour, suspicious IPs |
| GET /api/suspicious | flagged IPs with score, level and reasons |
| GET /api/ip?ip=1.2.3.4 | everything known about one IP |
| GET /api/top-ips | 10 most active IPs |
| GET /api/pages | 10 most visited pages |
| GET /api/status | count of each status code |
| GET /api/report.csv | per-IP report as CSV |
| POST /api/analyze | send log text in the body, get a summary back |

Example:

```
curl -X POST --data-binary @sample/access.log http://localhost:8080/api/analyze
```

## Sample output

The sample log has 180 requests from 12 IPs. Hidden in it are one IP
guessing the login password and another scanning for pages like
`/.env` and `/wp-admin`. Every normal IP scores 0, the two attackers
stand out clearly:

```
Suspicious IPs:
  185.220.14.7  score 90 (High)
      - asked for 14 different pages that do not exist (scanning)
      - tried to open sensitive paths 11 time(s)
      - 14 failed requests in total
      - used a scripted user agent (curl)
  103.87.44.19  score 55 (Medium)
      - 11 failed requests within 5 minutes (possible password guessing)
      - 16 failed requests in total
```

## Limitations and things I want to add

- Only access logs are supported. The nginx error log has a different
  format and would need its own parser.
- Everything is kept in memory, fine for one log file but not for
  very large logs. Reading in chunks would be the next step.
- The score limits are fixed numbers. A busier site would need them
  tuned, so moving them to a config file is on my list.
- Compare an IP against its own past behaviour instead of only fixed
  rules, so a sudden change from normal also gets flagged.
