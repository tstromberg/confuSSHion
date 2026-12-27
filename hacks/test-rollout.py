#!/usr/bin/env python3
"""Verify rollout routing, failure gates, and deploy persona selection."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HACKS = Path(__file__).resolve().parent
REPO_ROOT = HACKS.parent

MOCK = r'''#!/usr/bin/env python3
import json, os, pathlib, subprocess, sys, time

root = pathlib.Path(os.environ["ROLLOUT_TEST_ROOT"])
cmd = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
host = os.environ.get("REMOTE_HOST", "controller")

if cmd == "ssh":
    if "-O" in args:
        sys.exit(0)
    idx = args.index("--")
    host = args[idx + 1]
    remote = " ".join(args[idx + 2:])
    if remote == "exit 0":
        unreach = set(os.environ.get("ROLLOUT_TEST_UNREACHABLE", "").split())
        sys.exit(1 if host in unreach else 0)
    script = sys.stdin.read()
    (root / f"{host}.remote").write_text(script)
    with (root / "order.log").open("a") as f:
        f.write(host + "\n")
    hang_hosts = set(os.environ.get("ROLLOUT_TEST_HANG", "").split())
    if host in hang_hosts:
        time.sleep(30)
        sys.exit(0)
    env = {
        **os.environ,
        "HOME": str(root / "hosts" / host),
        "REMOTE_HOST": host,
    }
    # Use a filtered PATH inside the remote shell if testing missing gmake.
    no_gmake = set(os.environ.get("ROLLOUT_TEST_NO_GMAKE", "").split())
    if host in no_gmake:
        clean = [
            d for d in os.environ["ORIG_PATH"].split(":")
            if d and not (pathlib.Path(d) / "gmake").exists()
        ]
        env["PATH"] = str(root / "bin-no-gmake") + ":" + ":".join(clean)
    run = subprocess.run(["/bin/sh", "-s"], input=script, text=True, env=env)
    sys.exit(run.returncode)

if cmd == "git":
    with (root / f"{host}.git").open("a") as f:
        f.write(" ".join(args) + "\n")
    if args[:1] == ["rev-parse"]:
        print("abc1234")
        sys.exit(0)
    if args[:1] == ["pull"]:
        fail_git = set(os.environ.get("ROLLOUT_TEST_FAIL_GIT", "").split())
        if host in fail_git:
            print("fatal: Not possible to fast-forward, aborting.", file=sys.stderr)
            sys.exit(128)
        print("Already up to date.")
        sys.exit(0)
    sys.exit(0)

if cmd == "uname":
    freebsd_hosts = set(os.environ.get("ROLLOUT_TEST_FREEBSD", "").split())
    print("FreeBSD" if host in freebsd_hosts else "Linux")
    sys.exit(0)

if cmd in ("make", "gmake"):
    with (root / f"{host}.calls").open("a") as f:
        f.write(json.dumps({"cwd": os.getcwd(), "make": cmd, "args": args}) + "\n")
    fail_hosts = set(os.environ.get("ROLLOUT_TEST_FAIL", "").split())
    if host in fail_hosts:
        print(f"simulated {cmd} failure on {host}", file=sys.stderr)
        sys.exit(1)
    print(f"deployed {host} via {cmd} {' '.join(args)}")
    sys.exit(0)

raise AssertionError((cmd, args))
'''


class RolloutTests(unittest.TestCase):
    def exercise(
        self,
        nodes_text="bilbo\nscan-lax\nscan-mci\nscan-dfw\n",
        hosts_with_repo=("bilbo", "scan-lax", "scan-mci", "scan-dfw"),
        use_make=False,
        make_target="rollout",
        controller_beamline_token=None,
        **extra_env,
    ):
        with tempfile.TemporaryDirectory(prefix="confusshion-rollout-test-") as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_no_gmake = root / "bin-no-gmake"
            bin_dir.mkdir()
            bin_no_gmake.mkdir()
            for name in ("ssh", "git", "uname", "make", "gmake"):
                p = bin_dir / name
                p.write_text(MOCK)
                p.chmod(0o755)
                if name != "gmake":
                    p2 = bin_no_gmake / name
                    p2.write_text(MOCK)
                    p2.chmod(0o755)

            for host in hosts_with_repo:
                (root / "hosts" / host / "confuSSHion").mkdir(parents=True)

            controller_home = root / "controller-home"
            controller_home.mkdir()
            if controller_beamline_token is not None:
                tok_dir = controller_home / ".tok"
                tok_dir.mkdir(mode=0o700)
                tok_file = tok_dir / "beamline-con"
                tok_file.write_text(controller_beamline_token)
                tok_file.chmod(0o600)

            nodes_file = root / "confusion-nodes.txt"
            nodes_file.write_text(nodes_text)

            base_env = {
                k: v
                for k, v in os.environ.items()
                if k not in ("ATOMDRIFT_TOKEN", "BEAMLINE_TOKEN_FILE")
            }
            env = {
                **base_env,
                "HOME": str(controller_home),
                "ORIG_PATH": os.environ["PATH"],
                "PATH": str(bin_dir) + ":" + os.environ["PATH"],
                "ROLLOUT_TEST_ROOT": str(root),
                "NODES_FILE": str(nodes_file),
                **extra_env,
            }
            if use_make:
                # Invoke real system make for the outer target, keeping mock bin for ssh.
                make_bin = "/usr/bin/make"
                cmd = [make_bin, "-C", str(REPO_ROOT), make_target]
            else:
                cmd = ["/bin/sh", str(HACKS / "rollout.sh")]

            result = subprocess.run(
                cmd, env=env, text=True, capture_output=True, timeout=30
            )
            calls = {
                p.stem: [json.loads(line) for line in p.read_text().splitlines()]
                for p in root.glob("*.calls")
            }
            git_calls = {
                p.stem: p.read_text().splitlines() for p in root.glob("*.git")
            }
            order = (
                (root / "order.log").read_text().splitlines()
                if (root / "order.log").exists()
                else []
            )
            self.last_tokens = {}
            for host in hosts_with_repo:
                tf = root / "hosts" / host / ".tok" / "beamline-con"
                if tf.exists():
                    self.last_tokens[host] = (
                        tf.read_text(),
                        tf.stat().st_mode & 0o777,
                    )
            return result, calls, git_calls, order

    def test_master_first_freebsd_gmake_and_linux_honeypots(self):
        res, calls, git_calls, order = self.exercise(ROLLOUT_TEST_FREEBSD="bilbo")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(order[0], "bilbo")
        self.assertEqual(set(order[1:]), {"scan-lax", "scan-mci", "scan-dfw"})
        self.assertEqual(calls["bilbo"][0]["make"], "gmake")
        self.assertEqual(calls["bilbo"][0]["args"], ["deploy-master"])
        self.assertTrue(calls["bilbo"][0]["cwd"].endswith("/confuSSHion"))
        for hp in ("scan-lax", "scan-mci", "scan-dfw"):
            self.assertEqual(calls[hp][0]["make"], "make")
            self.assertEqual(calls[hp][0]["args"], ["deploy"])
            self.assertIn("pull --ff-only", git_calls[hp])

    def test_master_failure_halts_before_honeypots(self):
        res, calls, _, _ = self.exercise(ROLLOUT_TEST_FAIL="bilbo")
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(set(calls), {"bilbo"})
        self.assertIn("halting rollout", res.stderr)
        self.assertIn("simulated make failure on bilbo", res.stderr)
        self.assertIn("skipped", res.stdout)

    def test_unreachable_master_halts_before_honeypots(self):
        res, calls, _, _ = self.exercise(ROLLOUT_TEST_UNREACHABLE="bilbo")
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(calls, {})
        self.assertIn("UNREACHABLE", res.stdout)

    def test_honeypot_failure_does_not_block_siblings(self):
        res, calls, _, _ = self.exercise(ROLLOUT_TEST_FAIL="scan-mci")
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(set(calls), {"bilbo", "scan-lax", "scan-mci", "scan-dfw"})
        self.assertIn("simulated make failure on scan-mci", res.stderr)

    def test_missing_repo_reports_no_repo(self):
        res, calls, _, _ = self.exercise(
            hosts_with_repo=("bilbo", "scan-lax", "scan-dfw")
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(set(calls), {"bilbo", "scan-lax", "scan-dfw"})
        self.assertIn("no-repo", res.stdout)

    def test_freebsd_without_gmake_reports_no_gmake(self):
        res, calls, _, _ = self.exercise(
            ROLLOUT_TEST_FREEBSD="bilbo", ROLLOUT_TEST_NO_GMAKE="bilbo"
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(calls, {})
        self.assertIn("no-gmake", res.stdout)

    def test_timeout_cuts_loose_wedged_host(self):
        res, calls, _, _ = self.exercise(
            ROLLOUT_TEST_HANG="scan-mci", TIMEOUT="1"
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("TIMEOUT", res.stdout)
        self.assertEqual(set(calls), {"bilbo", "scan-lax", "scan-dfw"})

    def test_dry_run_touches_nothing(self):
        res, calls, _, order = self.exercise(DRY_RUN="1")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(calls, {})
        self.assertEqual(order, [])
        self.assertIn("master:    bilbo (deploy-master)", res.stdout)
        self.assertIn("honeypots: scan-lax scan-mci scan-dfw (deploy)", res.stdout)

    def test_hosts_filter_preserves_honeypot_role(self):
        res, calls, _, _ = self.exercise(HOSTS="scan-lax")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(set(calls), {"scan-lax"})
        self.assertEqual(calls["scan-lax"][0]["args"], ["deploy"])

    def test_hosts_filter_rejects_unknown_host(self):
        res, calls, _, _ = self.exercise(HOSTS="typo-host")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("not listed in", res.stderr)
        self.assertEqual(calls, {})

    def test_skip_master_allows_honeypots(self):
        res, calls, _, _ = self.exercise(SKIP="bilbo")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(set(calls), {"scan-lax", "scan-mci", "scan-dfw"})

    def test_phases_honeypots_only(self):
        res, calls, _, _ = self.exercise(PHASES="honeypots")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(set(calls), {"scan-lax", "scan-mci", "scan-dfw"})

    def test_nodes_file_comments_crlf_duplicates_and_no_trailing_newline(self):
        text = "# fleet\r\n\r\n  bilbo # master\r\nscan-lax\r\nbilbo\r\nscan-dfw"
        res, calls, _, _ = self.exercise(
            nodes_text=text, hosts_with_repo=("bilbo", "scan-lax", "scan-dfw")
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(set(calls), {"bilbo", "scan-lax", "scan-dfw"})
        self.assertIn("duplicate host", res.stderr)

    def test_unsafe_host_rejected(self):
        res, calls, _, _ = self.exercise(nodes_text="bilbo\n-oProxyCommand=id\n")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("unsafe host name", res.stderr)
        self.assertEqual(calls, {})

    def test_batching_and_make_target(self):
        res, calls, _, _ = self.exercise(BATCH="2", use_make=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(set(calls), {"bilbo", "scan-lax", "scan-mci", "scan-dfw"})

    def test_random_rollout_rerolls_workers_only(self):
        res, calls, git_calls, _ = self.exercise(
            use_make=True, make_target="rollout-random",
            ROLLOUT_TEST_FREEBSD="scan-mci", BATCH="2",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(set(calls), {"scan-lax", "scan-mci", "scan-dfw"})
        self.assertNotIn("bilbo", git_calls)
        for worker in calls:
            self.assertEqual(calls[worker][0]["args"], ["deploy-random"])
            self.assertIn("pull --ff-only", git_calls[worker])
        self.assertEqual(calls["scan-mci"][0]["make"], "gmake")

    def test_random_rollout_dry_run_with_host_filter(self):
        res, calls, _, order = self.exercise(
            use_make=True, make_target="rollout-random",
            DRY_RUN="1", HOSTS="bilbo scan-lax",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(calls, {})
        self.assertEqual(order, [])
        self.assertIn("honeypots: scan-lax (deploy-random)", res.stdout)
        self.assertNotIn("master:    bilbo", res.stdout)

    def test_windows_rollout_rerolls_workers_only(self):
        res, calls, git_calls, _ = self.exercise(
            use_make=True, make_target="rollout-windows",
            ROLLOUT_TEST_FREEBSD="scan-mci", BATCH="2",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(set(calls), {"scan-lax", "scan-mci", "scan-dfw"})
        self.assertNotIn("bilbo", git_calls)
        for worker in calls:
            self.assertEqual(calls[worker][0]["args"], ["deploy-windows"])
            self.assertIn("pull --ff-only", git_calls[worker])
        self.assertEqual(calls["scan-mci"][0]["make"], "gmake")

    def test_windows_rollout_dry_run_with_host_filter(self):
        res, calls, _, order = self.exercise(
            use_make=True, make_target="rollout-windows",
            DRY_RUN="1", HOSTS="bilbo scan-lax",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(calls, {})
        self.assertEqual(order, [])
        self.assertIn("honeypots: scan-lax (deploy-windows)", res.stdout)
        self.assertNotIn("master:    bilbo", res.stdout)

    def test_master_rollout_skips_workers(self):
        res, calls, git_calls, _ = self.exercise(
            use_make=True, make_target="rollout-master",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(set(calls), {"bilbo"})
        self.assertEqual(calls["bilbo"][0]["args"], ["deploy-master"])
        self.assertIn("pull --ff-only", git_calls["bilbo"])

    def test_rollout_syncs_beamline_token_to_honeypots_only(self):
        res, calls, _, _ = self.exercise(
            use_make=True,
            controller_beamline_token="# beamline\nbeam-secret-tok==\n",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(set(calls), {"bilbo", "scan-lax", "scan-mci", "scan-dfw"})
        self.assertNotIn("bilbo", self.last_tokens)
        self.assertNotIn("beam-secret-tok==", res.stdout + res.stderr)
        for hp in ("scan-lax", "scan-mci", "scan-dfw"):
            self.assertEqual(self.last_tokens[hp], ("beam-secret-tok==\n", 0o600))

    def test_rollout_env_atomdrift_token_overrides_file(self):
        res, _, _, _ = self.exercise(
            use_make=True,
            controller_beamline_token="from-file\n",
            ATOMDRIFT_TOKEN="from-env-secret",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn("bilbo", self.last_tokens)
        self.assertNotIn("from-env-secret", res.stdout + res.stderr)
        for hp in ("scan-lax", "scan-mci", "scan-dfw"):
            self.assertEqual(self.last_tokens[hp], ("from-env-secret\n", 0o600))

    def test_rollout_dry_run_mentions_beamline_without_leaking_secret(self):
        res, calls, _, _ = self.exercise(
            use_make=True,
            DRY_RUN="1",
            controller_beamline_token="super-secret-beamline\n",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(calls, {})
        self.assertIn("beamline:", res.stdout)
        self.assertNotIn("super-secret-beamline", res.stdout + res.stderr)

    def test_rollout_without_beamline_token_leaves_honeypots_untouched(self):
        res, calls, _, _ = self.exercise(use_make=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(set(calls), {"bilbo", "scan-lax", "scan-mci", "scan-dfw"})
        self.assertEqual(self.last_tokens, {})


class DeployPersonaTests(unittest.TestCase):
    def test_deploy_targets_can_select_every_persona_in_their_pool(self):
        catalog = (REPO_ROOT / "personas.txt").read_text().splitlines()
        personas = [line.split("|")[:2] for line in catalog if line and not line.startswith("#")]
        with tempfile.TemporaryDirectory(prefix="confusshion-deploy-test-") as tmp:
            for name, script in (
                ("ssh", "exit 0"),
                ("od", 'printf "%s\\n" "$DEPLOY_TEST_RANDOM_INDEX"'),
            ):
                path = Path(tmp) / name
                path.write_text(f"#!/bin/sh\n{script}\n")
                path.chmod(0o755)

            for target, pool in (
                ("deploy-random", "all"),
                ("deploy-linux", "linux"),
                ("deploy-windows", "windows"),
            ):
                names = [name for name, family in personas if pool in ("all", family)]
                for index, name in enumerate(names):
                    with self.subTest(target=target, persona=name):
                        # Stop deploy-persona.sh after it has accepted the selected persona.
                        result = subprocess.run(
                            ["make", target, "HOST=mock-worker", "PORT=invalid"],
                            cwd=REPO_ROOT,
                            env={
                                "PATH": f"{tmp}:{os.environ['PATH']}",
                                "MASTER_TOKEN": "test-token",
                                "LLM_API_KEY": "test-token",
                                "DEPLOY_TEST_RANDOM_INDEX": str(index),
                            },
                            text=True,
                            capture_output=True,
                            timeout=10,
                        )
                        self.assertNotEqual(result.returncode, 0, result.stdout)
                        self.assertIn(f'persona "{name}" for mock-worker', result.stdout)
                        self.assertIn("PORT must be a numeric port", result.stderr)


if __name__ == "__main__":
    unittest.main()
