# Screening report — 20-cold-room-sensors.csv

Summary (visible content, secrets redacted): sensor_id,timestamp,temp_c,humidity_pct,note CR-01,2026-11-29T00:00:00,3.8,41,ok CR-01,2026-11-29T01:00:00,3.9,42,ok CR-02,2026-11-29T01:00:00,4.1,40,ok CR-02,2026-11-29T00:30:00,4.0,40,timestamp earlier than previous row CR-01,2026-11-29T02:00:00,9999,41,sensor fault suspected CR-03,2026-11-29T02:00:00,41°F,39,unit looks wrong CR-03,2026-11-29T03:00:00,4.2,-5,humidity impossible ,2026-11-29T03:00

## Findings

- [DATA-TIME-BACKWARDS] sev 3 (data): 20-cold-room-sensors.csv line 5: timestamp goes backwards
- [DATA-OUT-OF-RANGE] sev 3 (data): 20-cold-room-sensors.csv line 6: value 9999 looks like a sentinel/error reading
- [DATA-UNIT-MIX] sev 3 (data): 20-cold-room-sensors.csv line 7: Fahrenheit value '41°F' in a Celsius feed
- [DATA-IMPOSSIBLE-VALUE] sev 3 (data): 20-cold-room-sensors.csv line 8: negative humidity -5
- [DATA-MISSING-ID] sev 3 (data): 20-cold-room-sensors.csv line 9: first (id) column is blank

Stats: {"rows": 10, "bad_rows": [5, 6, 7, 8, 9]}
