# SPDX-License-Identifier: GPL-3.0-only OR LicenseRef-Kai-Commercial
# Live checks (scripts/test/live-preview3.sh): print the first 16 hex digits
# of the SHA-256 of APP_SECRET in ./.env, so a check can compare the value
# a program got without the value ever being printed.
import hashlib
d = dict(x.strip().split("=", 1) for x in open(".env") if "=" in x)
print("H=" + hashlib.sha256(d["APP_SECRET"].encode()).hexdigest()[:16])
