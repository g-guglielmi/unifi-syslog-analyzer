# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue:
open the repository's **Security** tab and choose **Report a
vulnerability** (GitHub private vulnerability reporting).

Include what you found, how to reproduce it, and the version or image
tag you tested. You can expect a first reply within a week.

## Supported versions

Only the latest release is supported. Fixes ship as a new release; the
`:latest` image is additionally rebuilt every month on the current
Python base image so it keeps receiving OS and Python patches.

## Scope notes

The dashboard deliberately has no authentication and the collector
accepts unauthenticated UDP syslog — both are documented in the README's
*Security notes*. Reports that depend only on reaching those ports from
an untrusted network describe a deployment issue rather than a
vulnerability, but hardening ideas are welcome as normal issues.
