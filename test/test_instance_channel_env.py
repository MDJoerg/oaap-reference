#!/usr/bin/env python3
"""0.1.491 (runtime 2.48, RFC-0146 §13): OAAP_INSTANCE_CHANNEL.

Every instance learns the channel it runs on -- production, test or
rehearsal -- written where the environment of an install is computed, and
platform-owned, so an operator cannot claim a channel the record does not
have. Node-RED reads only on a production instance that received a release.

Run: python3 test/test_instance_channel_env.py
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM_DIR = os.path.join(HERE, "..", "platform")
fails = 0


def ok(label, cond, detail=""):
    global fails
    fails += not cond
    print(f"{'PASS' if cond else 'FAIL'}  {label}")
    if not cond and detail:
        print(f"      {str(detail)[:500]}")


sys.path.insert(0, PLATFORM_DIR)
import appctl  # noqa: E402

src = open(os.path.join(PLATFORM_DIR, "appctl.py"), encoding="utf-8").read()
ok("der Name der Variable", appctl.CHANNEL_ENV == "OAAP_INSTANCE_CHANNEL")
ok("sie gehört der Plattform (nicht per `app config set`)", "OAAP_INSTANCE_CHANNEL" in appctl.RESERVED_ENV)

body = src[src.index("def _install_from_dir("):]
body = body[:body.index("\ndef ", 10)]
line = re.search(r'env\[CHANNEL_ENV\] = (.+)', body)
ok("geschrieben, wo die Umgebung einer Installation entsteht", bool(line))
ok("eine Probe heißt rehearsal, sonst der Kanal, Vorgabe production",
   bool(line) and line.group(1).strip() == '"rehearsal" if rehearsal else (channel or "production")',
   line.group(1) if line else "")
ok("vor save_env, also im Container", bool(line) and body.index("env[CHANNEL_ENV]") < body.index("save_env(name, env, ident)"))
ok("nach der Bestimmung des Kanals", bool(line) and body.index("channel = resolve_channel(") < body.index("env[CHANNEL_ENV]"))

print("")
print("FAILED: %d" % fails if fails else "ALL PASSED")
sys.exit(1 if fails else 0)
