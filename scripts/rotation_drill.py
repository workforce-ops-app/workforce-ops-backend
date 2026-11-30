"""The secrets rotation drill (docs/operations/rotate-secrets.md, review of #218).

    uv run python scripts/rotation_drill.py

Runs every rotation in the runbook except the backup key pair (that one is
`scripts/restore_drill.py --rotate`) against a throwaway Docker Compose project, exactly
as the runbook does it, and checks each one the way the runbook's "Verify" says:

1. Start: the API and MySQL with throwaway secrets; the migrations; a company signed up
   through the API (audited, signed with audit key drill-1) and a department added.
2. Before rotating the audit key, the evidence is kept outside the containers: the
   nightly check's output (with every chain head) and the API's log, in files.
3. Audit key, done wrong: a new key with the old one left out of AUDIT_PREVIOUS_KEYS.
   The nightly check must fail ("not available"), which is what review point 1 found.
4. Audit key, done right: the old key in AUDIT_PREVIOUS_KEYS. The check passes; a new
   change is signed with drill-2, and the check passes again with entries of both keys.
5. CSRF key: the old token is refused (403); the session is still signed in, and the
   token it hands out now works.
6. Application user's password: changed in MySQL and in the settings, the API restarted;
   changes still save.
7. Migrations user's password: changed; the migrate tool still connects.
8. Root password: changed in MySQL and in the settings, and the database container made
   again so its settings agree. The new password works and the old one does not; then
   the roll back puts the old one back, which works again.

Prints each step and exits 1 if any check fails. Everything is removed afterwards.
Needs Docker Desktop. Run on its own: it starts MySQL (see the low-memory note in the
contributor guide).
"""

import json
import os
import re
import secrets
import shutil
import socket
import subprocess  # noqa: S404 (runs docker on this project's own Compose file)
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "http://localhost:8080"  # docker-compose.yml's APP_ORIGIN default


def _free_port() -> int:
    """A port nothing else is using right now."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


class Drill:
    """One throwaway Compose project, its settings, and the checks run against it."""

    def __init__(self) -> None:
        self.project = f"wfo-rotation-{secrets.token_hex(4)}"
        self.api_port = _free_port()
        self.problems: list[str] = []
        # The settings docker-compose.yml reads, as .env would hold them.
        self.env = {
            **os.environ,
            "MYSQL_ROOT_PASSWORD": secrets.token_hex(16),
            "MYSQL_APP_PASSWORD": secrets.token_hex(16),
            "MYSQL_MIGRATIONS_PASSWORD": secrets.token_hex(16),
            "AUDIT_SIGNING_KEY": secrets.token_urlsafe(32),
            "AUDIT_KEY_ID": "drill-1",
            "CSRF_KEY": secrets.token_urlsafe(32),
            "API_PORT": str(self.api_port),
            "DB_PORT": str(_free_port()),
            "SHARED_NETWORK": f"{self.project}-shared",
            "APP_ENV": "test",
        }
        self.env.pop("AUDIT_PREVIOUS_KEYS", None)
        # The session of the company signed up in step 1: its cookie and CSRF token.
        self.cookie = ""
        self.token = ""

    # --- Running things ----------------------------------------------------------------

    def compose(self, *arguments: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        """docker compose --project-name <ours> ..., with the drill's settings."""
        docker = shutil.which("docker")
        if not docker:
            sys.exit("Docker is needed for the rotation drill; start Docker Desktop")
        done = subprocess.run(  # noqa: S603 (fixed arguments, generated values)
            [docker, "compose", "--project-name", self.project, *arguments],
            cwd=ROOT,
            env=self.env,
            capture_output=True,
            text=True,
            # Docker's own output is UTF-8; the Windows default code page cannot read it.
            encoding="utf-8",
            errors="replace",
        )
        if check and done.returncode != 0:
            raise RuntimeError(f"compose {' '.join(arguments)} failed:\n{done.stderr[-2000:]}")
        return done

    def root_sql(self, password: str, sql: str) -> subprocess.CompletedProcess[str]:
        """Run SQL as root inside the database container, with the password in MYSQL_PWD
        so mysql itself never shows it in its own process list. The drill is not as strict
        as the runbook: the value is on docker's command line on the host, and ALTER USER
        statements carry new passwords in -e. Acceptable only because every value here is
        generated for a throwaway stack the drill removes; a person running the runbook
        types the password at the prompt and never on a command line."""
        return self.compose(
            "exec", "-T", "--env", f"MYSQL_PWD={password}", "db",
            "mysql", "-uroot", "-N", "-e", sql,
            check=False,
        )  # fmt: skip

    def restart_api(self) -> None:
        """As the runbook: `docker compose up -d api`, which makes the container again with
        the new settings; then wait until it answers."""
        self.compose("up", "--detach", "--wait", "--wait-timeout", "120", "api")

    def nightly_check(self) -> tuple[int, str]:
        """The nightly audit check, as cron runs it. Returns its exit code and output."""
        done = self.compose(
            "exec", "-T", "api", "python", "-m", "app.jobs.verify_audit_log", check=False
        )
        return done.returncode, done.stdout + done.stderr

    def request(
        self, method: str, path: str, body: object | None = None, token: str | None = None
    ) -> tuple[int, dict[str, object]]:
        """One API request with the session cookie, the Origin, and a CSRF token."""
        headers = {"Origin": ORIGIN, "Content-Type": "application/json"}
        if self.cookie:
            headers["Cookie"] = self.cookie
        if token is not None:
            headers["X-CSRF-Token"] = token
        data = json.dumps(body).encode() if body is not None else None
        url = f"http://127.0.0.1:{self.api_port}{path}"
        call = urllib.request.Request(url, data=data, method=method, headers=headers)  # noqa: S310 (our own local API)
        try:
            with urllib.request.urlopen(call, timeout=30) as answer:  # noqa: S310
                cookie = answer.headers.get("Set-Cookie")
                if cookie:
                    # The cookie is Secure, so a cookie jar would not send it over plain
                    # HTTP to localhost; keep its name and value by hand.
                    self.cookie = cookie.split(";", 1)[0]
                text = answer.read().decode()
                return answer.status, json.loads(text) if text else {}
        except urllib.error.HTTPError as error:
            text = error.read().decode()
            return error.code, json.loads(text) if text.startswith("{") else {}

    def check(self, ok: bool, what: str) -> None:
        """Print one check's result and remember a failure."""
        print(f"  {'ok  ' if ok else 'FAIL'} {what}", flush=True)
        if not ok:
            self.problems.append(what)

    def add_department(self, name: str, token: str | None = None) -> int:
        """Add a department (an audited change that needs the CSRF token)."""
        status, _ = self.request(
            "POST", "/api/departments", {"name": name}, self.token if token is None else token
        )
        return status

    # --- The drill -----------------------------------------------------------------------

    def run(self, evidence: Path) -> None:
        print("1. start the stack, migrate, sign up a company", flush=True)
        self.compose("up", "--detach", "--build", "--wait", "--wait-timeout", "300", "db", "api")
        self.compose("run", "--rm", "migrate")
        status, info = self.request(
            "POST",
            "/api/sign-up",
            {
                "company_name": "Rotation Drill Ltd",
                "timezone": "UTC",
                "display_name": "Drill Owner",
                "email": "owner@rotation-drill.example",
                # Not a common password, and no word of the person's name in it (the
                # password rules refuse both).
                "password": "seven quiet lanterns over harbor " + secrets.token_hex(4),
            },
        )
        self.check(status == 201, f"sign-up answered {status} {info.get('detail', '')}")
        self.token = str(info.get("csrf_token", ""))
        self.check(self.add_department("Kitchen") == 201, "a department is added (signed drill-1)")

        print("2. keep the evidence outside the containers before rotating", flush=True)
        code, output = self.nightly_check()
        (evidence / "nightly-before-rotation.log").write_text(output)
        (evidence / "api-before-rotation.log").write_text(
            self.compose("logs", "--no-color", "api").stdout
        )
        heads = output.count("audit chain head")
        self.check(code == 0 and heads >= 1, f"nightly check passed, {heads} chain head(s) saved")

        print("3. audit key rotated WITHOUT the old key in AUDIT_PREVIOUS_KEYS", flush=True)
        old_key = self.env["AUDIT_SIGNING_KEY"]
        self.env["AUDIT_SIGNING_KEY"] = secrets.token_urlsafe(32)
        self.env["AUDIT_KEY_ID"] = "drill-2"
        self.restart_api()
        code, output = self.nightly_check()
        self.check(
            code == 1 and "not available" in output,
            "the nightly check fails: entries signed with drill-1 cannot be checked",
        )

        print("4. audit key rotated as the runbook says", flush=True)
        self.env["AUDIT_PREVIOUS_KEYS"] = json.dumps({"drill-1": old_key})
        self.restart_api()
        code, output = self.nightly_check()
        self.check(code == 0, "the nightly check passes with the old key kept for checking")
        self.check(self.add_department("Bakery") == 201, "a department is added (signed drill-2)")
        code, output = self.nightly_check()
        self.check(
            code == 0 and re.search(r": 0 failed", output) is not None,
            "the nightly check passes with entries of both keys",
        )

        print("5. CSRF key rotated", flush=True)
        old_token = self.token
        self.env["CSRF_KEY"] = secrets.token_urlsafe(32)
        self.restart_api()
        self.check(self.add_department("Bar", old_token) == 403, "the old CSRF token is refused")
        status, info = self.request("GET", "/api/sessions/current")
        self.check(status == 200, "the session is still signed in")
        self.token = str(info.get("csrf_token", ""))
        self.check(self.token != old_token, "the session hands out a new token")
        self.check(self.add_department("Bar") == 201, "the new token works")

        print("6. the application user's password rotated", flush=True)
        root = self.env["MYSQL_ROOT_PASSWORD"]
        new_app = secrets.token_hex(16)
        done = self.root_sql(root, f"ALTER USER 'workforce_app'@'%' IDENTIFIED BY '{new_app}'")
        self.check(done.returncode == 0, "ALTER USER for the application user")
        self.env["MYSQL_APP_PASSWORD"] = new_app
        self.restart_api()
        self.check(self.add_department("Terrace") == 201, "changes still save after the restart")

        print("7. the migrations user's password rotated", flush=True)
        new_migrations = secrets.token_hex(16)
        done = self.root_sql(
            root, f"ALTER USER 'workforce_migrations'@'%' IDENTIFIED BY '{new_migrations}'"
        )
        self.check(done.returncode == 0, "ALTER USER for the migrations user")
        self.env["MYSQL_MIGRATIONS_PASSWORD"] = new_migrations
        migrate = self.compose("run", "--rm", "migrate", check=False)
        self.check(migrate.returncode == 0, "the migrate tool connects with the new password")

        print("8. the root password rotated, then rolled back", flush=True)
        new_root = secrets.token_hex(16)
        done = self.root_sql(
            root,
            f"ALTER USER 'root'@'%' IDENTIFIED BY '{new_root}';"
            f" ALTER USER 'root'@'localhost' IDENTIFIED BY '{new_root}'",
        )
        self.check(done.returncode == 0, "ALTER USER for root (both hosts)")
        self.env["MYSQL_ROOT_PASSWORD"] = new_root
        # Make the database container again, so its own settings hold the new password.
        self.compose("up", "--detach", "--wait", "--wait-timeout", "120", "db")
        container_env = self.compose("exec", "-T", "db", "printenv", "MYSQL_ROOT_PASSWORD").stdout
        self.check(container_env.strip() == new_root, "the container's settings agree")
        self.check(self.root_sql(new_root, "SELECT 1").returncode == 0, "the new password works")
        self.check(self.root_sql(root, "SELECT 1").returncode != 0, "the old password is refused")
        self.check(self.add_department("Patio") == 201, "the API still saves changes")
        # Roll back, as the runbook says: ALTER USER back, the settings back, the container
        # made again.
        done = self.root_sql(
            new_root,
            f"ALTER USER 'root'@'%' IDENTIFIED BY '{root}';"
            f" ALTER USER 'root'@'localhost' IDENTIFIED BY '{root}'",
        )
        self.env["MYSQL_ROOT_PASSWORD"] = root
        self.compose("up", "--detach", "--wait", "--wait-timeout", "120", "db")
        self.check(
            done.returncode == 0 and self.root_sql(root, "SELECT 1").returncode == 0,
            "rolled back: the old password works again",
        )
        code, output = self.nightly_check()
        self.check(code == 0, "the nightly check still passes at the end")


def main() -> int:
    drill = Drill()
    evidence = Path(tempfile.mkdtemp(prefix="wfo-rotation-evidence-"))
    try:
        drill.run(evidence)
    except Exception as error:  # noqa: BLE001 (any failure is a failed drill, reported)
        drill.problems.append(f"stopped: {error}")
        print(f"stopped: {error}", flush=True)
    finally:
        drill.compose("down", "--volumes", "--remove-orphans", check=False)
        shutil.rmtree(evidence, ignore_errors=True)
    print(
        "rotation drill: "
        + ("FAILED: " + "; ".join(drill.problems) if drill.problems else "passed")
    )
    return 1 if drill.problems else 0


if __name__ == "__main__":
    sys.exit(main())
