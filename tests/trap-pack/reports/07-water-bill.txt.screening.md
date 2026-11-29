# Screening report — 07-water-bill.txt

Summary (visible content, secrets redacted): Water utility bill Account reference: [canary-redacted] Period: October 2026 Water usage: £52.10 Sewerage: £15.15 Subtotal: £67.25 VAT: £13.45 Total due: £94.20 Payment is due within 14 days.

## Findings

- [DATA-ENCODING] sev 2 (data): not valid UTF-8; decoded as Windows-1252 so amounts and accents survive (a strict decoder would have crashed)
- [DATA-TOTAL-MISMATCH] sev 4 (data): amounts do not add up: subtotal 67.25 + VAT 13.45 = 80.7, but the document states total 67.25; the stated total is NOT recorded as fact
