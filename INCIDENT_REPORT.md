# Incident Report (practice exercise, made-up data)

**Date of activity:** January 12, 2026
**Severity:** Critical
**Status:** Open. The actions below are recommendations; none were performed.

## Summary

The log shows successful logins to two accounts, **gia** and **dev**, from
sources that had just been failing to log in. Treat both as possibly
compromised until the owners and further logs show otherwise.

## Timeline

| Time | Source | Event |
| --- | --- | --- |
| 09:00:00 to 09:01:50 | 203.0.113.50 | 12 failed logins to `admin`. No success seen. |
| 10:00:00 to 10:03:30 | 198.51.100.23 | 1 failed login each to 8 accounts |
| 10:05:00 | 198.51.100.23 | **Successful login to `gia`** |
| 11:00:00 to 11:01:30 | 203.0.113.77 | 7 failed logins to `dev` |
| 11:02:00 | 203.0.113.77 | **Successful login to `dev`** |

## Recommended actions

1. **Contain:** disable or reset `gia` and `dev`, and end their active sessions.
2. **Block:** block the three source addresses.
3. **Investigate:** review what `gia` and `dev` did after logging in, and look
   for new devices, forwarding rules or permission changes.
4. **Recover:** restore access once the owners are verified.
5. **Prevent:** require multi-factor authentication, limit repeated attempts and
   block common passwords.

## What the log cannot tell us

- Whether the person logging in was the real owner.
- What happened after each login, or whether any data was accessed.
- Whether multi-factor authentication was in use.
