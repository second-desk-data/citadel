# Bulwark Log Queries

The same five hunts from the detection pack, written as searches you can run today. Each hunt appears for Splunk, for Elastic style KQL, and as a plain grep over a web server access log where grep can carry it. Adjust field names to your platform. Field names differ across shops and the ideas matter more than the spelling.

## 1. ARTEX style user agents

Splunk:

```
index=web (http_user_agent="*norma/0.4*" OR http_user_agent="*artex-enrich/1.0*")
| stats count by src_ip, http_user_agent, uri_path
```

Elastic KQL:

```
user_agent.original: ("*norma/0.4*" or "*artex-enrich/1.0*")
```

grep over an access log:

```
grep -E "norma/0\.4|artex-enrich/1\.0" access.log
```

## 2. Failed attempt burst from one source

Splunk:

```
index=web (status=401 OR status=403)
| bin _time span=5m
| stats count by _time, src_ip
| where count > 40
```

Elastic KQL, then group by source address in a table or watch:

```
http.response.status_code: (401 or 403)
```

grep can count failures per address for a first look:

```
grep -E '" (401|403) ' access.log | awk '{print $1}' | sort | uniq -c | sort -nr | head
```

## 3. Servers reaching out to AI service domains

Run this one against DNS or proxy logs, scoped to server segments.

Splunk:

```
index=dns (query="api.anthropic.com" OR query="api.deepseek.com" OR query="open.bigmodel.cn" OR query="api.x.ai" OR query="api.openai.com")
| stats count by src_ip, query
```

Elastic KQL:

```
dns.question.name: ("api.anthropic.com" or "api.deepseek.com" or "open.bigmodel.cn" or "api.x.ai" or "api.openai.com")
```

## 4. Source map download, then internal route calls

This is the sequence hunt. One source downloads a map and then starts calling routes that only the source code names. Run it as two passes joined on the source address.

Splunk:

```
index=web uri_path="*.js.map"
| stats earliest(_time) as map_time by src_ip
| join src_ip [
    search index=web uri_path="/api/internal/*" OR uri_path="/api/private/*"
    | stats earliest(_time) as api_time, count as api_calls by src_ip ]
| where api_time > map_time
```

Elastic: search first for the map downloads to collect source addresses, then search those addresses against internal route patterns in the hours that follow.

```
url.path: *.js.map
```

```
source.ip: (paste the addresses from the first search) and url.path: ("/api/internal/*" or "/api/private/*")
```

## 5. JWT with alg none

The encoded opening of a token header that declares alg none starts with the characters eyJhbGciOiJub25l. Search for that string anywhere a full token gets logged, and search decoded header fields where your platform provides them.

Splunk:

```
index=web "eyJhbGciOiJub25l*"
| stats count by src_ip, uri_path
```

Elastic KQL:

```
http.request.headers.Authorization: "eyJhbGciOiJub25l*"
```

grep over logs that record Authorization headers:

```
grep "eyJhbGciOiJub25l" access.log
```

A note on this hunt. Most platforms do not log Authorization headers, for good reason. If yours does not, the hunt moves to your token verification logs, where a decoded alg value of none should be recorded as a rejection reason. Search there for the word none next to your algorithm field.
