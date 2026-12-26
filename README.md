# Login Threat Detector

A small Python tool that reads a login log and flags signs of an attack.
**All data is made up.** IP addresses come from ranges reserved for examples.

This is a personal learning project, built with help from an AI assistant
(Claude).

## What it detects

| Alert | Rule | MITRE ATT&CK | Severity |
| --- | --- | --- | --- |
| Brute force | 5+ failures, one source and account, within 5 minutes | T1110.001 Password Guessing | High |
| Password spraying | Failures on 5+ accounts from one source within 10 minutes | T1110.003 Password Spraying | High |
| Success after attack | A matching login succeeds within 30 minutes of either alert | T1078 Valid Accounts | Critical |

## Run it

Needs Python 3.9 or newer. No extra packages.

    python make_sample_logs.py
    python detector.py
    python -m unittest

See [INCIDENT_REPORT.md](INCIDENT_REPORT.md) for a write-up of the sample alerts.

## Limits

- Reports only the first burst for each source (and account, for brute force).
- Misses slow attacks that stay under the thresholds.
- Misses attacks spread across many source addresses.
- A shared office address with many forgotten passwords could look like spraying.
- Reads a file, not a live feed. All times are assumed to be in one time zone.
