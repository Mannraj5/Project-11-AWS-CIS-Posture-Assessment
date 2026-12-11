# scan-history

Written by the weekly-scan workflow only. Each Monday it adds a redacted summary of the
CIS scan (`results/scans/<date>-weekly.json`), a row per account in
`results/history.csv`, and redraws `results/trend.png`. No account IDs, ARNs or resource
names: the workflow checks with `python -m posture lint` before it pushes.
