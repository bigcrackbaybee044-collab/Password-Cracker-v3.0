# Password Login-Hardening Audit v3.0

This repository contains an offline login-hardening audit. It does not make network
requests or attempt credentials.

Run:

```bash
python3 password_bruteforce_v3.0.py
```

Optional lockout settings:

```bash
python3 password_bruteforce_v3.0.py \
  --attempt-limit 5 \
  --window-seconds 900 \
  --lockout-seconds 900
```
