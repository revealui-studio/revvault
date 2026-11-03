"""Synthetic lifecycle regressions. Never invoke Docker or the root fixture."""

import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys
import stat
import signal
from contextlib import contextmanager

SPEC = importlib.util.spec_from_file_location(
    "service_provisioning_driver", Path(__file__).with_name("service_provisioning_driver.py"))
driver = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(driver)


def fixture_stdout(stage):
    lines = ["running 1 test"]
    if stage == "original":
        lines += ["test " + driver.NATIVE_TEST + " ... ok",
                  "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s"]
    lines += [marker + " synthetic test data" for marker in driver.STAGE_MARKERS[stage]]
    lines += ["test " + driver.NATIVE_TEST + " ... ok", "",
              "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s", ""]
    return "\n".join(lines).encode()


@contextmanager
def bounded_probe():
    # A regression to blocking FIFO opens must fail the test, not hang CI.
    def expired(_signum, _frame):
        raise AssertionError("synthetic read exceeded its deadline")
    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, 2)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


class MemoryJournal:
    def __init__(self):
        self.saved = []

    def save(self, value):
        self.saved.append(copy.deepcopy(value))


class FakeEngine:
    """Model daemon objects surviving interrupted clients and lost responses."""
    def __init__(self):
        self.identity = {"context": "default", "endpoint": "unix:///synthetic", "daemon": "engine-one", "architecture": "x86_64"}
        self.volumes = {}
        self.containers = {}
        self.calls = []
        self.fail_wait = False
        self.fail_stop = False
        self.kill_stuck = False
        self.lose_create = False
        self.lose_remove = False
        self.exit_code = 0
        self.log_override = None

    def current(self, expected):
        driver.need(self.identity == expected, "docker_identity_changed")

    def inspect(self, kind, identifier):
        rows = self.volumes if kind == "volume" else self.containers
        if identifier in rows:
            return copy.deepcopy(rows[identifier])
        for value in rows.values():
            if value.get("Name") == "/" + identifier:
                return copy.deepcopy(value)
        raise driver.Hold("missing_original")

    def run(self, args, **kwargs):
        self.calls.append(list(args))
        if args[:2] == ["volume", "create"]:
            name = args[-1]
            labels = dict(args[i+1].split("=", 1) for i, value in enumerate(args) if value == "--label")
            self.volumes[name] = {"Name": name, "Labels": labels, "CreatedAt": "original-birth",
                                  "Mountpoint": "/synthetic/" + name, "Driver": "local", "Options": None}
            return name + "\n"
        if args[0] == "create":
            name = args[args.index("--name") + 1]
            identifier = driver.digest(name.encode())
            labels = dict(args[i+1].split("=", 1) for i, value in enumerate(args) if value == "--label")
            mounts = []
            for i, value in enumerate(args):
                if value == "--mount":
                    fields = args[i+1].split(",")
                    options = dict(s.split("=", 1) for s in fields if "=" in s)
                    mounts.append({"Name": options["src"], "Destination": options["dst"],
                                   "RW": "readonly" not in fields, "Type": "volume"})
            self.containers[identifier] = {"Id": identifier, "Name": "/" + name,
                "Image": args[-2], "Config": {"Labels": labels, "Entrypoint": [driver.ENTRYPOINT],
                                               "Cmd": ["--nocapture"], "Tty": False},
                "HostConfig": {"NetworkMode": "none", "RestartPolicy": {"Name": "no"}, "AutoRemove": False},
                "Mounts": mounts, "State": {"Running": False, "Paused": False, "Restarting": False,
                "Dead": False, "Pid": 0, "Status": "created", "ExitCode": 0, "OOMKilled": False}}
            if self.lose_create:
                self.lose_create = False
                raise driver.Hold("lost_create_response")
            return identifier + "\n"
        if args[0] == "start":
            self.containers[args[1]]["State"].update(Running=True, Pid=123, Status="running")
            return args[1] + "\n"
        if args[0] == "wait":
            state = self.containers[args[1]]["State"]
            if self.fail_wait and state["Running"]:
                raise driver.Hold("wait_timeout")
            state.update(Running=False, Pid=0, Status="exited", ExitCode=self.exit_code)
            return str(self.exit_code) + "\n"
        if args[0] in {"stop", "kill"}:
            if args[0] == "stop" and self.fail_stop:
                raise driver.Hold("stop_timeout")
            if not self.kill_stuck:
                self.containers[args[-1]]["State"].update(Running=False, Pid=0, Status="exited")
            return args[-1] + "\n"
        if args[0] == "logs":
            stage = self.containers[args[1]]["Config"]["Labels"][driver.LABEL + ".role"]
            stdout = fixture_stdout(stage) if self.log_override is None else self.log_override
            kwargs["logs"][0].write_bytes(stdout)
            kwargs["logs"][1].write_bytes(b"")
            return ""
        if args[0] == "rm":
            driver.need(not self.containers[args[1]]["State"]["Running"], "still_running")
            del self.containers[args[1]]
            if self.lose_remove:
                self.lose_remove = False
                raise driver.Hold("lost_remove_response")
            return args[1] + "\n"
        if args[:2] == ["container", "ls"]:
            identifier = args[args.index("--filter") + 1].split("=", 1)[1]
            return identifier if identifier in self.containers else ""
        if args[:2] == ["volume", "rm"]:
            driver.need(not self.containers, "volume_cleanup_before_retirement")
            del self.volumes[args[2]]
            return args[2] + "\n"
        if args[:2] == ["volume", "ls"]:
            return ""
        raise AssertionError(args)


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.journal = MemoryJournal()
        self.engine = FakeEngine()
        self.state = {"schema": 1, "fixture": "revvault-native-service-custody", "run": "a" * 32,
            "status": "HOLD", "engine": copy.deepcopy(self.engine.identity), "source": "b" * 64,
            "image": "sha256:" + "c" * 64, "volumes": {}, "containers": {}, "provider_admission": "held"}
        self.fixture = driver.Fixture(self.journal, self.engine, self.state)

    def tearDown(self):
        self.temp.cleanup()

    def interrupted(self):
        self.engine.fail_wait = True
        with self.assertRaises(driver.Hold):
            self.fixture.execute(self.directory)

    def test_success_retires_each_original_before_handoff_and_removes_volumes_last(self):
        self.fixture.execute(self.directory)
        self.assertEqual(self.state["status"], "PASS")
        self.assertEqual(self.state["provider_admission"], "held")
        actions = [call[0] for call in self.engine.calls]
        creates = [i for i, action in enumerate(actions) if action == "create"]
        removals = [i for i, action in enumerate(actions) if action == "rm"]
        self.assertTrue(creates[0] < removals[0] < creates[1] < removals[1] < creates[2] < removals[2])
        self.assertFalse(self.engine.containers)
        self.assertFalse(self.engine.volumes)
        self.assertEqual(len({row["id"] for row in self.state["containers"].values()}), 3)

    def test_interrupted_client_reconciles_original_and_never_resumes(self):
        self.interrupted()
        original = self.state["containers"]["original"]["id"]
        self.fixture.reconcile()
        self.assertEqual(self.state["status"], "RETIRED_FAILED")
        self.assertEqual(list(self.state["containers"]), ["original"])
        self.assertIn(["rm", original], self.engine.calls)

    def test_lost_create_response_resolves_exact_name_and_labels(self):
        self.engine.lose_create = True
        with self.assertRaises(driver.Hold):
            self.fixture.execute(self.directory)
        self.assertIsNone(self.state["containers"]["original"]["id"])
        original = next(iter(self.engine.containers))
        self.fixture.reconcile()
        self.assertEqual(self.state["containers"]["original"]["id"], original)
        self.assertEqual(self.state["status"], "RETIRED_FAILED")

    def test_missing_original_is_hold_not_permission_to_remove_volumes(self):
        self.interrupted()
        self.engine.containers.clear()
        with self.assertRaisesRegex(driver.Hold, "missing_original"):
            self.fixture.reconcile()
        self.assertEqual(self.state["status"], "HOLD")
        self.assertEqual(len(self.engine.volumes), 4)

    def test_foreign_container_is_not_stopped_or_removed(self):
        self.interrupted()
        row = next(iter(self.engine.containers.values()))
        row["Config"]["Labels"][driver.LABEL] = "foreign"
        before = len(self.engine.calls)
        with self.assertRaisesRegex(driver.Hold, "container_identity_changed"):
            self.fixture.reconcile()
        self.assertFalse(any(call[0] in {"stop", "kill", "rm"} for call in self.engine.calls[before:]))

    def test_changed_daemon_cannot_receive_retirement_commands(self):
        self.interrupted()
        self.engine.identity["daemon"] = "replacement"
        before = len(self.engine.calls)
        with self.assertRaisesRegex(driver.Hold, "docker_identity_changed"):
            self.fixture.reconcile()
        self.assertEqual(len(self.engine.calls), before)

    def test_lost_removal_response_preserves_hold_even_when_container_disappears(self):
        self.interrupted()
        self.engine.lose_remove = True
        with self.assertRaisesRegex(driver.Hold, "lost_remove_response"):
            self.fixture.reconcile()
        with self.assertRaisesRegex(driver.Hold, "missing_original"):
            self.fixture.reconcile()
        self.assertEqual(self.state["status"], "HOLD")
        self.assertEqual(len(self.engine.volumes), 4)

    def test_failed_stop_and_nonterminating_kill_cannot_handoff(self):
        self.interrupted()
        self.engine.fail_stop = True
        self.engine.kill_stuck = True
        with self.assertRaisesRegex(driver.Hold, "wait_timeout"):
            self.fixture.reconcile()
        self.assertFalse(self.state["containers"]["original"]["retired"])
        self.assertEqual(len(self.engine.volumes), 4)

    def test_nonzero_fixture_exit_retires_but_never_launches_replacement(self):
        self.engine.exit_code = 42
        with self.assertRaisesRegex(driver.Hold, "native_fixture_failed"):
            self.fixture.execute(self.directory)
        self.fixture.reconcile()
        self.assertEqual(self.state["status"], "RETIRED_FAILED")
        self.assertEqual(list(self.state["containers"]), ["original"])

    def test_replaced_volume_birth_is_not_removed(self):
        self.interrupted()
        self.engine.volumes[self.fixture.name("custody")]["CreatedAt"] = "new-birth"
        with self.assertRaisesRegex(driver.Hold, "volume_replaced"):
            self.fixture.reconcile()
        self.assertEqual(len(self.engine.volumes), 4)

    def test_unknown_daemon_build_outcome_remains_hold_without_cleanup(self):
        self.state["build"] = {"intent": True, "confirmed": False}
        with self.assertRaisesRegex(driver.Hold, "daemon_build_outcome_unknown"):
            self.fixture.reconcile()
        self.assertEqual(self.state["status"], "HOLD")
        self.assertFalse(self.engine.calls)

    def test_zero_exit_with_no_executed_test_cannot_handoff(self):
        self.engine.log_override = b"running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.00s\n"
        with self.assertRaisesRegex(driver.Hold, "native_test_summary_missing"):
            self.fixture.execute(self.directory)
        self.fixture.reconcile()
        self.assertEqual(self.state["status"], "RETIRED_FAILED")
        self.assertEqual(list(self.state["containers"]), ["original"])


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=driver.ROOT)
        self.directory = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_preflight_hold_reports_actual_journal_state_without_creating_run(self):
        for existing in (False, True):
            with self.subTest(existing=existing):
                if existing:
                    journal = driver.Journal(self.directory)
                    journal.save({"schema": 1, "fixture": "revvault-native-service-custody",
                                  "run": "a" * 32, "status": "HOLD",
                                  "engine": FakeEngine().identity, "source": None, "image": None,
                                  "containers": {}, "volumes": {}, "provider_admission": "held"})
                    journal.close()
                path = self.directory / "current.json"
                before = path.read_bytes() if existing else None
                output = io.StringIO()
                with patch.object(driver, "state_directory", return_value=self.directory), \
                     patch.object(driver, "Engine", side_effect=driver.Hold("docker_command_timeout")), \
                     patch.object(driver, "Fixture") as fixture, patch("sys.stderr", output):
                    self.assertEqual(driver.main(["run"]), 1)
                    fixture.assert_not_called()
                self.assertEqual(path.read_bytes() if path.exists() else None, before)
                self.assertEqual({entry.name for entry in self.directory.iterdir()},
                                 {"lock", "current.json"} if existing else {"lock"})
                self.assertIn("preflight did not complete", output.getvalue())
                self.assertIn("existing lifecycle journal unchanged" if existing
                              else "no fixture resources requested", output.getvalue())
                self.assertNotIn("retained lifecycle journal", output.getvalue())

    def test_initial_journal_replace_sync_failure_is_not_reported_as_unchanged(self):
        journal = driver.Journal(self.directory)
        journal.save({"schema": 1, "fixture": "revvault-native-service-custody",
                      "run": "a" * 32, "status": "RETIRED_FAILED",
                      "engine": FakeEngine().identity, "source": None, "image": None,
                      "containers": {}, "volumes": {}, "provider_admission": "held"})
        before = journal.path.read_bytes()
        journal.close()
        original_fsync = os.fsync

        def directory_sync_failure(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("synthetic directory sync failure")
            return original_fsync(fd)

        output = io.StringIO()
        with patch.object(driver, "state_directory", return_value=self.directory), \
             patch.object(driver, "Engine", return_value=FakeEngine()), \
             patch.object(driver, "Fixture") as fixture, patch("sys.stderr", output), \
             patch.object(driver.os, "fsync", side_effect=directory_sync_failure):
            self.assertEqual(driver.main(["run"]), 1)
            fixture.assert_not_called()
        after = (self.directory / "current.json").read_bytes()
        self.assertNotEqual(after, before)  # Rename was visible; durability was not confirmed.
        self.assertEqual(json.loads(after)["status"], "HOLD")
        self.assertIn("journal durability unconfirmed; no cleanup attempted", output.getvalue())
        self.assertNotIn("journal unchanged", output.getvalue())

    def test_fsynced_compare_and_swap_rejects_another_writer(self):
        journal = driver.Journal(self.directory)
        try:
            journal.save({"first": True})
            journal.path.write_bytes(b"changed\n")
            with self.assertRaisesRegex(driver.Hold, "compare_and_swap"):
                journal.save({"second": True})
            self.assertEqual(journal.path.read_bytes(), b"changed\n")
        finally:
            journal.close()

    def test_save_never_publishes_an_unreloadable_oversized_journal(self):
        journal = driver.Journal(self.directory)
        try:
            with self.assertRaisesRegex(driver.Hold, "journal_too_large"):
                journal.save({"oversized": "x" * (1024 * 1024)})
            self.assertFalse(journal.path.exists())
        finally:
            journal.close()

    def test_symlink_journal_is_never_followed(self):
        target = self.directory / "other"
        target.write_bytes(b"untouched")
        (self.directory / "current.json").symlink_to(target)
        with self.assertRaises(OSError):
            driver.Journal(self.directory)
        self.assertEqual(target.read_bytes(), b"untouched")

    def test_fifo_journal_is_rejected_without_blocking(self):
        os.mkfifo(self.directory / "current.json", 0o600)
        with bounded_probe(), self.assertRaisesRegex(driver.Hold, "unsafe_journal"):
            driver.Journal(self.directory)

    def test_concurrent_worktree_owner_cannot_take_lock(self):
        journal = driver.Journal(self.directory)
        try:
            with self.assertRaisesRegex(driver.Hold, "already_owned"):
                driver.Journal(self.directory)
        finally:
            journal.close()

    def test_private_directory_rejects_symlink_and_shared_mode(self):
        child = self.directory / "private"
        child.mkdir(mode=0o755)
        with self.assertRaisesRegex(driver.Hold, "not_private"):
            driver.private_directory(child)
        child.chmod(0o700)
        link = self.directory / "alias"
        link.symlink_to(child)
        with self.assertRaisesRegex(driver.Hold, "unsafe_state_directory"):
            driver.private_directory(link)

    def test_terminal_flag_without_original_retirement_is_rejected(self):
        journal = driver.Journal(self.directory)
        try:
            journal.save({"schema": 1, "fixture": "revvault-native-service-custody", "run": "a" * 32,
                "status": "RETIRED_FAILED", "engine": {"context": "default", "endpoint": "unix:///synthetic", "daemon": "one", "architecture": "x86_64"},
                "source": "b" * 64, "image": "sha256:" + "c" * 64,
                "provider_admission": "held", "containers": {}, "volumes": {
                    "custody": {"name": driver.PREFIX + "-" + "a" * 32 + "-custody", "removed": False}}})
            with self.assertRaisesRegex(driver.Hold, "terminal_resources_remain"):
                journal.load()
        finally:
            journal.close()

    def test_post_replace_fsync_failure_poison_stops_all_further_actions(self):
        journal = driver.Journal(self.directory)
        real_fsync = os.fsync

        def fail_directory(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("synthetic directory fsync failure")
            real_fsync(fd)

        try:
            with patch.object(os, "fsync", fail_directory):
                with self.assertRaisesRegex(driver.Hold, "journal_durability_unconfirmed"):
                    journal.save({"visible_but_not_durable": True})
            self.assertTrue(journal.failed)
            self.assertTrue(journal.path.exists())
            with self.assertRaisesRegex(driver.Hold, "journal_durability_unconfirmed"):
                journal.save({"must_not_replace": True})
            engine = FakeEngine()
            fixture = driver.Fixture(journal, engine, {"engine": engine.identity})
            with self.assertRaisesRegex(driver.Hold, "journal_durability_unconfirmed"):
                fixture.check_engine()
            self.assertFalse(engine.calls)
        finally:
            journal.close()


class CommandTests(unittest.TestCase):
    def setUp(self):
        # Exercise the bounded process primitive with harmless Python children,
        # without constructing Engine or inspecting any Docker/account state.
        self.engine = driver.Engine.__new__(driver.Engine)
        self.engine.binary = sys.executable

    def test_client_timeout_is_hold(self):
        with self.assertRaisesRegex(driver.Hold, "docker_command_timeout"):
            self.engine.call(["-c", "import time; time.sleep(10)"], timeout=0.05)

    def test_descendant_that_changes_session_is_bound_killed_and_reaped(self):
        with tempfile.TemporaryDirectory() as directory:
            pidfile = Path(directory) / "child"
            code = ("import os,time\n"
                    "pid=os.fork()\n"
                    "if pid == 0:\n"
                    " os.setsid()\n"
                    " os.close(1); os.close(2)\n"
                    " time.sleep(10)\n"
                    "else:\n"
                    " open(" + repr(str(pidfile)) + ", 'w').write(str(pid))\n")
            self.engine.call(["-c", code], timeout=5)
            child = int(pidfile.read_text())
            with self.assertRaises(ProcessLookupError):
                os.kill(child, 0)
            self.assertFalse(driver.owned_children())

    def test_output_bound_applies_while_child_is_writing(self):
        with self.assertRaisesRegex(driver.Hold, "command_output_limit"):
            self.engine.call(["-c", "import os; os.write(1, b'x' * 2000000)"], timeout=5)

    def test_original_stdout_and_stderr_are_kept_separate(self):
        with tempfile.TemporaryDirectory() as directory:
            logs = (Path(directory) / "stdout", Path(directory) / "stderr")
            self.engine.call(["-c", "import os; os.write(1,b'out'); os.write(2,b'err')"], logs=logs)
            self.assertEqual(logs[0].read_bytes(), b"out")
            self.assertEqual(logs[1].read_bytes(), b"err")

    def test_configured_endpoint_is_pinned_internally(self):
        calls = []

        def reply(_self, args, **kwargs):
            calls.append((args, kwargs))
            if args == ["context", "show"]:
                return "selected\n"
            if args == ["context", "inspect", "selected"]:
                return json.dumps([{"Endpoints": {"docker": {"Host": "unix:///configured/socket"}}}])
            return json.dumps({"ID": "one", "OSType": "linux", "OperatingSystem": "Linux", "Architecture": "x86_64"})

        with patch.object(driver.Engine, "call", reply), patch.object(driver.shutil, "which", return_value="docker"), patch.dict(os.environ, {}, clear=True):
            engine = driver.Engine()
            self.assertEqual(engine.prefix, ["--host", "unix:///configured/socket"])
            self.assertEqual(engine.identity["context"], "selected")

    def test_remote_configured_endpoint_is_denied(self):
        def reply(_self, args, **kwargs):
            if args == ["context", "show"]:
                return "selected\n"
            return json.dumps([{"Endpoints": {"docker": {"Host": "tcp://remote:2375"}}}])

        with patch.object(driver.Engine, "call", reply), patch.object(driver.shutil, "which", return_value="docker"), patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(driver.Hold, "local_docker_engine_required"):
                driver.Engine()

    def test_arm_engine_is_not_native_x86_acceptance(self):
        def reply(_self, args, **kwargs):
            if args == ["context", "show"]:
                return "selected\n"
            if args == ["context", "inspect", "selected"]:
                return json.dumps([{"Endpoints": {"docker": {"Host": "unix:///configured/socket"}}}])
            return json.dumps({"ID": "one", "OSType": "linux", "OperatingSystem": "Linux", "Architecture": "aarch64"})

        with patch.object(driver.Engine, "call", reply), patch.object(driver.shutil, "which", return_value="docker"), patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(driver.Hold, "linux_docker_engine_required"):
                driver.Engine()

    def test_build_backend_environment_cannot_redirect_the_fixed_fixture(self):
        with patch.object(driver.shutil, "which", return_value="docker"), patch.dict(os.environ, {"BUILDX_BUILDER": "remote-builder"}, clear=True):
            with self.assertRaisesRegex(driver.Hold, "docker_context_required"):
                driver.Engine()


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "crates").mkdir()
        (self.root / "Cargo.toml").write_text("original manifest")
        (self.root / "Cargo.lock").write_text("original lock")
        (self.root / "crates/source.rs").write_text("original source")

    def tearDown(self):
        self.temp.cleanup()

    def test_snapshot_returns_complete_captured_manifest(self):
        archive_hash, manifest = driver.source_snapshot(self.root, self.root / "snapshot.tar")
        self.assertEqual(set(manifest), {"Cargo.toml", "Cargo.lock", "crates/source.rs"})
        self.assertEqual(manifest["Cargo.toml"]["sha256"], driver.digest(b"original manifest"))
        self.assertEqual(archive_hash, driver.digest((self.root / "snapshot.tar").read_bytes()))

    def test_concurrent_source_edit_is_rejected_before_build(self):
        original_addfile = driver.tarfile.TarFile.addfile

        def changed(archive, member, fileobj=None):
            original_addfile(archive, member, fileobj)
            if member.name == "Cargo.toml":
                (self.root / "Cargo.toml").write_text("edited concurrently")

        with patch.object(driver.tarfile.TarFile, "addfile", changed):
            with self.assertRaisesRegex(driver.Hold, "source_changed_after_capture"):
                driver.source_snapshot(self.root, self.root / "snapshot.tar")

    def test_fifo_source_is_rejected_before_read(self):
        source = self.root / "crates/source.rs"
        source.unlink()
        os.mkfifo(source)
        with bounded_probe(), self.assertRaisesRegex(driver.Hold, "source_not_regular"):
            driver.source_snapshot(self.root, self.root / "snapshot.tar")

    def test_crates_root_and_source_ancestor_links_are_denied(self):
        crates = self.root / "crates"
        crates.rename(self.root / "real-crates")
        crates.symlink_to(self.root / "real-crates", target_is_directory=True)
        with self.assertRaises(OSError):
            driver.source_manifest(self.root)
        crates.unlink()
        (self.root / "real-crates").rename(crates)
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            driver.source_manifest(alias)

    def test_empty_directory_inventory_is_bounded_before_sort(self):
        for index in range(10):
            (self.root / "crates" / str(index)).mkdir()
        with patch.object(driver, "SOURCE_NODES", 8), self.assertRaisesRegex(driver.Hold, "source_node_limit"):
            driver.source_manifest(self.root)

    def test_directory_depth_is_bounded(self):
        (self.root / "crates/one/two/three").mkdir(parents=True)
        with patch.object(driver, "SOURCE_DEPTH", 2), self.assertRaisesRegex(driver.Hold, "source_depth_limit"):
            driver.source_manifest(self.root)

    def test_post_capture_pass_enforces_aggregate_byte_limit_too(self):
        original_manifest = driver.source_manifest
        calls = 0

        def grow_after_capture(root, consume=None):
            nonlocal calls
            calls += 1
            if calls == 2:
                (self.root / "crates/extra-a").write_bytes(b"a" * 50)
                (self.root / "crates/extra-b").write_bytes(b"b" * 50)
            return original_manifest(root, consume)

        with patch.object(driver, "MAX_BYTES", 100), patch.object(driver, "source_manifest", grow_after_capture):
            with self.assertRaisesRegex(driver.Hold, "source_context_limit"):
                driver.source_snapshot(self.root, self.root / "snapshot.tar")

    def test_equal_mtime_source_edit_changes_actual_build_context_and_manifest(self):
        dockerfile = self.root / driver.DOCKERFILE
        dockerfile.parent.mkdir(parents=True)
        dockerfile.write_bytes((driver.ROOT / driver.DOCKERFILE).read_bytes())
        source = self.root / "crates/source.rs"
        before = source.stat()
        first_hash, first_manifest = driver.source_snapshot(self.root, self.root / "first.tar")
        source.write_text("modified source")  # Same length; restore the same mtime.
        os.utime(source, ns=(before.st_atime_ns, before.st_mtime_ns))
        second_hash, second_manifest = driver.source_snapshot(self.root, self.root / "second.tar")
        self.assertNotEqual(first_hash, second_hash)
        self.assertNotEqual(first_manifest["crates/source.rs"], second_manifest["crates/source.rs"])
        with driver.tarfile.open(self.root / "second.tar") as archive:
            self.assertEqual(archive.extractfile("crates/source.rs").read(), b"modified source")
            build = archive.extractfile(driver.DOCKERFILE).read().decode()
            # Inspect the ACTUAL captured build recipe: only dependency-download
            # caches may survive a content-changed image layer. This structural
            # guard is not a claim that Docker/Cargo compilation ran in this test.
            mounts = [dict(part.split("=", 1) for part in token.split("=", 1)[1].split(","))
                      for token in build.split() if token.startswith("--mount=")]
            self.assertEqual({mount["target"] for mount in mounts if mount["type"] == "cache"},
                             {"/usr/local/cargo/registry", "/usr/local/cargo/git"})


class OutputEvidenceTests(unittest.TestCase):
    def test_original_child_summary_does_not_replace_outer_stage_proof(self):
        evidence = driver.native_test_evidence("original", fixture_stdout("original"))
        self.assertEqual(evidence["passed"], 1)
        self.assertEqual(len(evidence["markers"]), 2)

    def test_empty_arbitrary_and_ignored_output_are_denied(self):
        valid = fixture_stdout("restore")
        invalid = [b"", b"synthetic original fixture output\n", valid.replace(b"1 passed; 0 failed; 0 ignored", b"0 passed; 0 failed; 1 ignored"), valid.replace(b"test " + driver.NATIVE_TEST.encode() + b" ... ok", b"test unrelated ... ok")]
        for stdout in invalid:
            with self.subTest(stdout=stdout), self.assertRaises(driver.Hold):
                driver.native_test_evidence("restore", stdout)

    def test_missing_or_wrong_stage_marker_is_denied(self):
        with self.assertRaisesRegex(driver.Hold, "native_stage_marker_missing"):
            driver.native_test_evidence("replacement", fixture_stdout("restore"))
        child_only = fixture_stdout("original").split(driver.STAGE_MARKERS["original"][0].encode())[0]
        with self.assertRaises(driver.Hold):
            driver.native_test_evidence("original", child_only)


if __name__ == "__main__":
    unittest.main()
