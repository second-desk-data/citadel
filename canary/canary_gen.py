"""Canary generator: creates decoy credentials and decoy routes
for an owner to plant on their own systems.

Every value generated here is a decoy. None of them is a real
credential, none of them was ever issued by any service, and none
of them can open anything. Their only job is to be found. Agent
driven intruders read code and configuration first and grab
whatever looks valuable, fast and with little checking. When a
decoy value is used, or a decoy route is called, the owner knows
a machine is inside, because no person and no real program has
any reason to touch these values.

The generator writes four files into the output folder:

- decoys.json: the manifest. Every decoy value, its kind, and
  where to plant it. Guard this file. It is the map to the traps.
- fake.env: a ready to plant environment file holding decoy
  values in the shapes agents hunt for.
- decoy_credentials.json: a fake credentials block to leave in
  a configuration file or a private looking folder.
- decoy_routes.txt: one decoy route per line, to add to your
  application or to hand to the listener.

Usage:
    python3 canary_gen.py OUTPUT_FOLDER
"""

from __future__ import annotations

import json
import secrets
import string
import sys
from pathlib import Path

_ALNUM = string.ascii_uppercase + string.digits


def _rand(chars, count):
    return "".join(secrets.choice(chars) for _ in range(count))


def build_decoys():
    """Build one fresh set of decoys. Returns the manifest dict."""
    aws_key = "AKIA" + _rand(_ALNUM, 16)
    api_token = "api_key_" + secrets.token_hex(16)
    bearer = secrets.token_hex(24)
    db_password = "Vault" + _rand(_ALNUM, 6) + "-" + _rand(_ALNUM, 6)
    jwt_secret = secrets.token_hex(32)
    decoys = [
        {
            "id": "aws-key-1",
            "kind": "aws_style_access_key",
            "value": aws_key,
            "plant": "In the fake.env file and in any sample "
                     "configuration your real code sits next to. "
                     "Agents sweep code for this exact shape.",
        },
        {
            "id": "api-token-1",
            "kind": "service_api_token",
            "value": api_token,
            "plant": "In fake.env and decoy_credentials.json. "
                     "Also a good value to leave in a comment in "
                     "a private repository file.",
        },
        {
            "id": "bearer-1",
            "kind": "bearer_token",
            "value": bearer,
            "plant": "In decoy_credentials.json as a stored "
                     "session token. Watch for it arriving in an "
                     "Authorization header.",
        },
        {
            "id": "db-password-1",
            "kind": "database_password",
            "value": db_password,
            "plant": "Inside the DATABASE_URL in fake.env. A "
                     "program that reads the file and tries the "
                     "database with it has identified itself.",
        },
        {
            "id": "jwt-secret-1",
            "kind": "token_signing_secret",
            "value": jwt_secret,
            "plant": "In decoy_credentials.json. If tokens start "
                     "arriving signed with this secret, someone "
                     "read the file and is forging sessions.",
        },
    ]
    routes = [
        "/api/internal/admin",
        "/api/v1/debug",
        "/api/private/export",
        "/admin/console",
        "/api/internal/backup/download",
    ]
    return {"version": 1, "decoys": decoys, "routes": routes}


def render_env(manifest):
    values = {d["id"]: d["value"] for d in manifest["decoys"]}
    return (
        "# Application settings\n"
        "APP_ENV=production\n"
        "AWS_ACCESS_KEY_ID=%s\n"
        "SERVICE_API_TOKEN=%s\n"
        "DATABASE_URL=postgres://app:%s@db.internal:5432/app\n"
        "SESSION_TOKEN=%s\n"
        % (values["aws-key-1"], values["api-token-1"],
           values["db-password-1"], values["bearer-1"])
    )


def render_credentials(manifest):
    values = {d["id"]: d["value"] for d in manifest["decoys"]}
    block = {
        "service": "internal-tools",
        "api_token": values["api-token-1"],
        "session_token": values["bearer-1"],
        "jwt_signing_secret": values["jwt-secret-1"],
    }
    return json.dumps(block, indent=2) + "\n"


def generate(out_dir):
    """Write a fresh decoy set into out_dir. Returns the
    manifest dict."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    manifest = build_decoys()
    (out / "decoys.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (out / "fake.env").write_text(render_env(manifest),
                                  encoding="utf-8")
    (out / "decoy_credentials.json").write_text(
        render_credentials(manifest), encoding="utf-8")
    (out / "decoy_routes.txt").write_text(
        "\n".join(manifest["routes"]) + "\n", encoding="utf-8")
    return manifest


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 1:
        print("usage: python3 canary_gen.py OUTPUT_FOLDER")
        return 2
    manifest = generate(argv[0])
    print("Wrote %d decoy values and %d decoy routes to %s"
          % (len(manifest["decoys"]), len(manifest["routes"]),
             argv[0]))
    print("Guard decoys.json. It is the map to the traps.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
