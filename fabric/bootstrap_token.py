"""Seed the SCRAM API client credential on a deployed stack, repeatably.

The deployed Django DB starts with no authtoken row (GOAL.md P5: "Seed ...
a token" was a manual lab step). This ensures the `admin` superuser exists,
creates/reads its DRF token, and writes it to the workstation's gitignored
`experiment/config/local.yaml` under `scram_api_token` -- the key every E8
script reads via e8lib.local_secrets().

    python bootstrap_token.py [--slice scram-e8-a]

The token prints redacted; it only lands in the local gitignored file.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e8lib import E8Session, cfg, log  # noqa: E402

PY = ("from django.contrib.auth import get_user_model;"
      "U=get_user_model();u,_=U.objects.get_or_create(username='admin');"
      "u.is_superuser=True;u.is_staff=True;u.save();"
      "from rest_framework.authtoken.models import Token;"
      "t,_=Token.objects.get_or_create(user=u);print('TOKEN',t.key)")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slice", default=cfg()["slice"]["topo_a"])
    ap.add_argument("--container", default="scram-django-1",
                    help="django service container on scram-vm")
    args = ap.parse_args(argv)

    sess = E8Session(args.slice)
    out, err = sess.run(sess.nodes["scram"],
                        f'docker exec {args.container} python manage.py shell -c "{PY}" '
                        "2>/dev/null | grep '^TOKEN ' | tail -1", timeout=180)
    m = re.search(r"TOKEN\s+([0-9a-f]{40})", out or "")
    if not m:
        log(f"token bootstrap failed: {(out + err)[:400]!r}")
        return 1
    token = m.group(1)

    from e8lib import CONFIG_DIR
    path = CONFIG_DIR / "local.yaml"
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    if re.search(r"(?m)^\s*scram_api_token:", text):
        text = re.sub(r"(?m)^(\s*)scram_api_token:.*$", rf"\1scram_api_token: {token}", text)
    elif re.search(r"(?m)^secrets:", text):
        text = text.rstrip("\n") + f"\n  scram_api_token: {token}\n"
    else:
        text = (text.rstrip("\n") + "\n\n" if text.strip() else "") + \
               f"# Local-only overrides (gitignored).\nsecrets:\n  scram_api_token: {token}\n"
    path.write_text(text, encoding="utf-8")
    log(f"scram_api_token seeded ({token[:6]}...) -> {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
