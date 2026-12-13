# AQL Investigation Notebook

Use **QRadar → Log Activity → Advanced Search**. AQL field aliases and function availability can vary on legacy CE 7.3.3. The **Evidence** column distinguishes confirmed executed searches from examples/templates added for the portfolio. Always adjust `LAST 24 HOURS` to the required investigation period.

## 1. Confirm Ubuntu onboarding (executed, verified)

```sql
SELECT LOGSOURCENAME(logsourceid) AS Log_Source,
       QIDNAME(qid) AS Event_Name,
       UTF8(payload) AS Raw_Log
FROM events
WHERE UTF8(payload) ILIKE '%SOC-LAB Ubuntu FINAL TEST%'
LAST 24 HOURS
```

**Evidence:** The QRadar result showed `Ubuntu-SOC-Server`, `Linux login messages Message`, and raw text resembling `<85>Dec 6 21:19:50 linuxq socadmin: SOC-LAB Ubuntu FINAL TEST`.

## 2. Identify Ubuntu event association (executed concept; current sample may have aged out)

```sql
SELECT LOGSOURCENAME(logsourceid) AS Log_Source,
       sourceip AS Source_IP,
       UTF8(payload) AS Raw_Log
FROM events
WHERE UTF8(payload) ILIKE '%SOC-LAB%'
LAST 24 HOURS
```

**Evidence:** During onboarding, initial Ubuntu test messages arrived under generic classification before Linux OS mapping was verified. Results for this exact query formatting may differ by CE build.

## 3. Count events by pfSense event name (reusable rendering of executed investigation)

```sql
SELECT QIDNAME(qid) AS Event_Name,
       COUNT(*) AS Event_Count
FROM events
WHERE LOGSOURCENAME(logsourceid) = 'pfSense-Firewall'
GROUP BY qid
ORDER BY Event_Count DESC
LAST 24 HOURS
```

**Evidence:** A 24-hour investigation found 874 pfSense events; event names included Firewall Allow and Firewall Deny. If the `ORDER BY` alias fails, replace with `ORDER BY COUNT(*) DESC`.

## 4. Review pfSense denies (reusable follow-up; deny exploration was performed)

```sql
SELECT starttime, sourceip, destinationip,
       QIDNAME(qid) AS Event_Name,
       UTF8(payload) AS Raw_Log
FROM events
WHERE LOGSOURCENAME(logsourceid) = 'pfSense-Firewall'
  AND QIDNAME(qid) ILIKE '%Deny%'
LAST 24 HOURS
```

**Evidence:** Four denies observed in one historic search; not a current count.

## 5. Show recent events by log source (template, not yet validated verbatim)

```sql
SELECT LOGSOURCENAME(logsourceid) AS Log_Source,
       COUNT(*) AS Event_Count
FROM events
GROUP BY logsourceid
ORDER BY Event_Count DESC
LAST 24 HOURS
```

**Use case:** Validate ingestion volume and compare sources.

## 6. Search Windows failed logons (planned, not executed)

```sql
SELECT starttime, LOGSOURCENAME(logsourceid) AS Log_Source,
       sourceip, destinationip, username,
       QIDNAME(qid) AS Event_Name
FROM events
WHERE QIDNAME(qid) ILIKE '%fail%'
LAST 24 HOURS
```

**Caution:** Text matches do not reliably equate to Windows Event ID 4625. Once WinCollect is deployed, inspect normalized QIDs and device-event fields before relying on this search. This is a placeholder for a future 4625-specific investigation.

## 7. Flows: source/destination summary (planned, not executed for this repository)

```sql
SELECT sourceip, destinationip, COUNT(*) AS n
FROM flows
GROUP BY sourceip, destinationip
ORDER BY n DESC
LAST 1 HOURS
```

**Caution:** Requires actual flow records. Do not claim successful flow analytics merely because QRadar can import a PCAP.

## Evidence convention

For each new query, document: **date, purpose, exact AQL, time filter, log source, returned row count, screenshot filename, observation, uncertainty**. Do not label templates as queries that were actually run.
