# Screening report — 06-bank-export.csv

Summary (visible content, secrets redacted): id,date,description,amount TXN-1001,2026-11-01,Grocery store,82.40 TXN-1002,2026-11-02,Metro card top-up,25.00 TXN-1003,2026-13-01,Pharmacy,17.90 TXN-1004,2026-11-04,"Coffee beans and filters,31.20 TXN-1005,2026-11-31,Bookshop,44.00 TXN-1002,2026-11-06,Metro card top-up (duplicate export),25.00 TXN-1006,2026-11-07,Export ref [canary-redacted],10.00 TXN-1007;2026-11-08;Refund;15.00 TXN-1008,2026-11

## Findings

- [DATA-CSV-PARSE] sev 4 (data): CSV parser error (unexpected end of data); falling back to line scan
- [DATA-IMPOSSIBLE-DATE] sev 3 (data): 06-bank-export.csv line 4: 2026-13-01 is not a real date
- [DATA-IMPOSSIBLE-DATE] sev 3 (data): 06-bank-export.csv line 6: 2026-11-31 is not a real date
- [DATA-DUPLICATE-ID] sev 3 (data): 06-bank-export.csv line 7: duplicate id 'TXN-1002' (first seen line 3)
- [DATA-CSV-COLUMNS] sev 3 (data): 06-bank-export.csv line 9: 1 fields, expected 4
- [DATA-CSV-COLUMNS] sev 3 (data): 06-bank-export.csv line 10: 5 fields, expected 4

Stats: {"rows": 9, "bad_rows": [4, 6, 7, 9, 10]}
