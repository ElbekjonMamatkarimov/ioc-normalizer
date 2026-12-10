# IOC normalizer

A local defensive-data utility that normalizes, classifies, deduplicates, and fingerprints IP addresses, domains, and SHA-256 indicators.

```bash
python3 ioc_normalizer.py sample_iocs.txt
```

No external lookups are performed. The short fingerprint helps correlate records without changing the original indicator value.
