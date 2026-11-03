#!/usr/bin/env python3
"""Own the fixed synthetic RevVault native fixture, locally and in CI.

Usage: python3 crates/core/tests/service_provisioning_driver.py [run|reconcile]
No arbitrary image, command, mount, state-root or Docker endpoint is accepted.
The ordinary operator owns this journal; it is not production/root admission.
SIGKILL, host loss or a lost Docker response can leave HOLD. A later invocation
only reconciles that original run; it never resumes or retries its test stages.
"""

import fcntl
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time


ROOT = Path(__file__).resolve().parents[3]
DOCKERFILE = "crates/core/tests/service-provisioning.Dockerfile"
ENTRYPOINT = "/usr/local/bin/revealfleet-native-service-tests"
PLATFORM = "linux/amd64"  # Receiver execution profile: native Linux x86_64 only.
PREFIX = "revealfleet-native-custody"
LABEL = "io.revealfleet.native-service-custody"
ROLES = ("custody", "recovery", "authority", "restored")
STAGES = ("original", "replacement", "restore")
MOUNTS = {
    "original": (("custody", "/var/lib/revvault", False),
                 ("recovery", "/root/revealfleet-backup-proof", False),
                 ("authority", "/root/revealfleet-recovery-authority", False)),
    "replacement": (("custody", "/var/lib/revvault", False),),
    "restore": (("restored", "/var/lib/revvault", False),
                ("recovery", "/root/revealfleet-backup-proof", True),
                ("authority", "/root/revealfleet-recovery-authority", True)),
}
MAX_BYTES = 64 * 1024 * 1024
SOURCE_NODES = 4096
SOURCE_DEPTH = 32
TERMINAL = {"PASS", "RETIRED_FAILED"}
# One operator wait/cost budget for socket-activated cold startup, not an SLO
# or a renewed per-request timeout. Effect deadlines remain independent.
STARTUP_BUDGET = 600
RETENTION_PROFILE = "revealfleet-native-custody-retention/v1"
HELPER_ROOT = Path("/usr/local/lib/revkit/work-service-helpers")
NATIVE_TEST = "native_service_provisioning_and_kernel_denial"
STAGE_MARKERS = {
    "original": ("native independent encrypted checkpoint PASS;", "native persistent custody prepare PASS;"),
    "replacement": ("native persistent custody replacement PASS;",),
    "restore": ("native independent fresh-volume restore PASS;",),
}


class Hold(Exception):
    """Uncertainty never becomes success, permission to retry, or retirement."""


def need(condition, code):
    if not condition:
        raise Hold(code)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def digest(body):
    return hashlib.sha256(body).hexdigest()


def source_path_allowed(path):
    if not isinstance(path, str) or not 0 < len(path) <= 4096:
        return False
    parts = path.split("/")
    return (len(parts) <= SOURCE_DEPTH + 1
            and (path in {"Cargo.toml", "Cargo.lock"} or (len(parts) > 1 and parts[0] == "crates"))
            and all(part and part not in {".", "..", "target", ".git", "node_modules", "__pycache__"}
                    and not part.startswith(".env") and not part.endswith(".pyc")
                    and Path(part).suffix not in {".age", ".pem", ".key"} for part in parts))


def private_directory(path, *, create=False):
    # Parent directories may be traversable, but never symlinks or writable by
    # another principal. Only the fixture's two new directories must be 0700.
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    for parent in reversed((path, *path.parents)):
        if create and not parent.exists():
            parent.mkdir(mode=0o700)
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022,
             "unsafe_state_directory")
        if parent == home or home in parent.parents:
            need(info.st_uid == os.getuid(), "state_ancestor_owner_changed")
    info = path.lstat()
    need(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
         "state_directory_not_private")


def state_directory():
    need(os.getuid() == os.geteuid() and os.getuid() != 0, "ordinary_operator_required")
    # Same passwd-home convention as the maintained native work-services owner;
    # HOME/XDG variables and disposable checkout paths cannot redirect authority.
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    base = home / ".local/share/revealfleet/work-services/native-service-custody"
    private_directory(base, create=True)
    result = base / "revvault"
    private_directory(result, create=True)
    return result


def check_native_retention():
    """Require the installed immutable idle owner before any new startup.

    This is a local cooperative lifecycle contract, not root/runtime admission.
    The native Journal lock excludes supported helper CAS throughout this run.
    No PATH lookup, arbitrary helper, mutable script or old-helper fallback.
    """
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    directory = source_directory(home / ".local/bin")
    try:
        fd = os.open("revealfleet-work-services", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                 and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o755
                 and before.st_size <= 1024, "native_retention_launcher_unverified")
            body = stream.read(1025)
            after = os.fstat(stream.fileno())
            need((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                 (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                 "native_retention_launcher_changed")
        pattern = (rb'#!/bin/sh\nexec /usr/bin/python3 -I ' + re.escape(os.fsencode(HELPER_ROOT)) +
                   rb'/([a-f0-9]{64})/work-services.py "\$@"\n')
        match = re.fullmatch(pattern, body)
        need(match is not None, "native_retention_launcher_unverified")
        expected = match[1].decode()
        helper = HELPER_ROOT / expected / "work-services.py"
        verify_retention_helper(helper, expected)
        response = Engine.__new__(Engine).command(
            ["/usr/bin/python3", "-I", str(helper), "native-fixture-profile"], timeout=30)
        need(response.encode() == canonical({"profile": RETENTION_PROFILE, "journal_schema": 2,
                                             "helper_sha256": expected}), "native_retention_profile_unverified")
        current_directory = source_directory(home / ".local/bin")
        try:
            held_parent, named_parent = os.fstat(directory), os.fstat(current_directory)
            need((held_parent.st_dev, held_parent.st_ino) == (named_parent.st_dev, named_parent.st_ino),
                 "native_retention_launcher_changed")
        finally:
            os.close(current_directory)
        named = os.stat("revealfleet-work-services", dir_fd=directory, follow_symlinks=False)
        need((named.st_dev, named.st_ino, named.st_mode, named.st_uid, named.st_nlink,
              named.st_size, named.st_mtime_ns, named.st_ctime_ns) ==
             (before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_nlink,
              before.st_size, before.st_mtime_ns, before.st_ctime_ns), "native_retention_launcher_changed")
    finally:
        os.close(directory)


def verify_retention_helper(path, expected):
    directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parent.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK,
                            dir_fd=directory)
            os.close(directory)
            directory = child
            info = os.fstat(directory)
            need(info.st_uid == 0 and not info.st_mode & 0o022, "native_retention_helper_custody")
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                 and stat.S_IMODE(info.st_mode) == 0o444 and 0 < info.st_size <= 128 * 1024,
                 "native_retention_helper_custody")
            need(digest(stream.read(128 * 1024 + 1)) == expected, "native_retention_helper_changed")
    finally:
        os.close(directory)


class Journal:
    def __init__(self, directory):
        self.directory = directory
        private_directory(directory)
        self.path = directory / "current.json"
        self.failed = False
        self.lock = os.open(directory / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(self.lock)
            need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                 and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600, "unsafe_lock")
            try:
                fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Hold("fixture_already_owned") from None
            self.check_lock()
            self.original = self.read()
        except BaseException:
            os.close(self.lock)
            raise

    def close(self):
        os.close(self.lock)

    def check_lock(self):
        private_directory(self.directory)
        held = os.fstat(self.lock)
        named = (self.directory / "lock").lstat()
        need(stat.S_ISREG(named.st_mode) and named.st_uid == os.getuid()
             and named.st_nlink == 1 and stat.S_IMODE(named.st_mode) == 0o600
             and (held.st_dev, held.st_ino) == (named.st_dev, named.st_ino),
             "fixture_lock_replaced")

    def read(self):
        private_directory(self.directory)
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                 and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600,
                 "unsafe_journal")
            data = stream.read(1024 * 1024 + 1)
            need(len(data) <= 1024 * 1024, "journal_too_large")
            return data

    def save(self, value):
        need(not self.failed, "journal_durability_unconfirmed")
        self.check_lock()
        need(self.read() == self.original, "journal_compare_and_swap_failed")
        # Only this owner's full validator may publish a release assertion.
        payload = {k: v for k, v in value.items() if k != "retention"}
        payload["schema"] = 2
        need(len(canonical(payload)) <= 1024 * 1024, "journal_too_large")
        self.validate(payload)
        phase = ("released" if payload["status"] in TERMINAL else
                 "starting" if payload["engine"] is None else "held")
        published = dict(payload, retention={"schema": 1, "phase": phase,
                                            "payload_sha256": digest(canonical(payload))})
        body = canonical(published)
        need(len(body) <= 1024 * 1024, "journal_too_large")
        name = self.directory / (".journal-" + secrets.token_hex(16))
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.replace(name, self.path)
            fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            # The rename may be visible without a confirmed directory fsync.
            # Poison this owner: no subsequent Docker action or cleanup success.
            self.failed = True
            raise Hold("journal_durability_unconfirmed") from None
        self.original = body

    def load(self):
        if self.original is None:
            return None
        value = json.loads(self.original)
        need(canonical(value) == self.original, "invalid_journal")
        self.validate(value)
        if value["schema"] == 2:
            projection = value.get("retention")
            payload = {k: v for k, v in value.items() if k != "retention"}
            phase = ("released" if value["status"] in TERMINAL else
                     "starting" if value["engine"] is None else "held")
            need(projection == {"schema": 1, "phase": phase,
                                "payload_sha256": digest(canonical(payload))},
                 "invalid_retention_projection")
            need(type(projection["schema"]) is int, "invalid_retention_projection")
        return value

    @staticmethod
    def validate(value):
        required = {"schema", "fixture", "run", "status", "engine", "source", "image",
                    "containers", "volumes", "provider_admission"}
        need(isinstance(value, dict) and required <= set(value), "invalid_journal")
        need(type(value.get("schema")) is int and value["schema"] in {1, 2}
             and value.get("fixture") == "revvault-native-service-custody"
             and re.fullmatch("[a-f0-9]{32}", value.get("run", "")), "invalid_journal")
        need(set(value) <= {"schema", "fixture", "run", "status", "engine", "source", "image",
                            "containers", "volumes", "provider_admission", "reason", "build", "source_manifest", "retention"}
             and value["status"] in TERMINAL | {"HOLD"}
             and value["provider_admission"] == "held", "invalid_journal_scope")
        if value["engine"] is None:
            need(value["schema"] == 2 and value["status"] in {"HOLD", "RETIRED_FAILED"}
                 and value["source"] is None and value["image"] is None
                 and value["containers"] == {} and value["volumes"] == {}
                 and "build" not in value and "source_manifest" not in value,
                 "unbound_engine_has_effects")
            return
        need(isinstance(value["engine"], dict)
             and set(value["engine"]) == {"context", "endpoint", "daemon", "architecture"}
             and all(isinstance(v, str) and 0 < len(v) <= 4096 for v in value["engine"].values()),
             "invalid_engine_binding")
        need(value["source"] is None or re.fullmatch("[a-f0-9]{64}", value["source"]), "invalid_source_binding")
        need(value["image"] is None or re.fullmatch("sha256:[a-f0-9]{64}", value["image"]), "invalid_image_binding")
        if value["source"] is not None:
            manifest = value.get("source_manifest")
            need(isinstance(manifest, dict) and 3 <= len(manifest) <= SOURCE_NODES
                 and {"Cargo.toml", "Cargo.lock", DOCKERFILE} <= set(manifest), "invalid_source_manifest")
            total = 0
            for path, row in manifest.items():
                need(source_path_allowed(path)
                     and isinstance(row, dict) and set(row) == {"sha256", "size", "mode"}
                     and isinstance(row["sha256"], str) and re.fullmatch("[a-f0-9]{64}", row["sha256"])
                     and type(row["size"]) is int and 0 <= row["size"] <= MAX_BYTES
                     and type(row["mode"]) is int and row["mode"] in {0o644, 0o755},
                     "invalid_source_manifest")
                total += row["size"]
            need(total <= MAX_BYTES, "invalid_source_manifest")
        else:
            need("source_manifest" not in value, "invalid_source_manifest")
        if "build" in value:
            need(set(value["build"]) == {"intent", "confirmed"}
                 and value["build"]["intent"] is True and type(value["build"]["confirmed"]) is bool,
                 "invalid_build_record")
        need(value["image"] is None or value.get("build") == {"intent": True, "confirmed": True},
             "image_without_confirmed_build")
        need(isinstance(value["volumes"], dict) and isinstance(value["containers"], dict)
             and set(value["volumes"]) <= set(ROLES) and set(value["containers"]) <= set(STAGES),
             "invalid_fixture_objects")
        for role, row in value["volumes"].items():
            need(isinstance(row, dict) and {"name", "identity", "removed"} <= set(row)
                 and set(row) <= {"name", "identity", "removed", "removal_intent"}
                 and row["name"] == PREFIX + "-" + value["run"] + "-" + role
                 and type(row["removed"]) is bool, "invalid_volume_record")
            identity = row["identity"]
            if identity is not None:
                need(isinstance(identity, dict)
                     and set(identity) == {"Name", "CreatedAt", "Mountpoint", "Driver", "Labels", "Options"}
                     and identity["Name"] == row["name"] and identity["Driver"] == "local"
                     and identity["Options"] in (None, {})
                     and all(isinstance(identity[k], str) and identity[k] for k in ("CreatedAt", "Mountpoint"))
                     and identity["Labels"] == {LABEL: value["run"], LABEL + ".role": role,
                                                LABEL + ".source": value["source"]},
                     "invalid_volume_identity")
            need(not row["removed"] or (identity is not None and row.get("removal_intent") is True),
                 "volume_removal_evidence_missing")
        for stage, row in value["containers"].items():
            need(isinstance(row, dict) and {"name", "id", "retired"} <= set(row)
                 and set(row) <= {"name", "id", "retired", "start_intent", "exit_code", "logs",
                                  "test_evidence", "terminal_observation", "removal_intent"}
                 and value["image"] and value["source"]
                 and row["name"] == PREFIX + "-" + value["run"] + "-" + stage
                 and (row["id"] is None or re.fullmatch("[a-f0-9]{64}", row["id"]))
                 and type(row["retired"]) is bool, "invalid_container_record")
            need(not row["retired"] or (row["id"] and row.get("removal_intent") is True
                                       and row.get("terminal_observation")), "retirement_evidence_missing")
            if row["retired"]:
                terminal = row["terminal_observation"]
                need(isinstance(terminal, dict)
                     and all(terminal.get(k) is False for k in ("Running", "Paused", "Restarting", "Dead"))
                     and type(terminal.get("Pid")) is int and terminal["Pid"] == 0
                     and terminal.get("Status") in {"created", "exited"}
                     and type(terminal.get("ExitCode")) is int and 0 <= terminal["ExitCode"] <= 255,
                     "invalid_terminal_observation")
            if "exit_code" in row:
                need(type(row["exit_code"]) is int and 0 <= row["exit_code"] <= 255,
                     "invalid_original_exit")
            if "logs" in row:
                need(isinstance(row["logs"], dict)
                     and set(row["logs"]) == {stage + ".stdout", stage + ".stderr"}
                     and all(isinstance(h, str) and re.fullmatch("[a-f0-9]{64}", h)
                             for h in row["logs"].values()), "invalid_log_evidence")
            if "test_evidence" in row:
                evidence = row["test_evidence"]
                need(isinstance(evidence, dict)
                     and evidence == {"test": NATIVE_TEST, "passed": 1, "failed": 0, "ignored": 0,
                                      "stage": stage, "markers": list(STAGE_MARKERS[stage])}
                     and all(type(evidence[k]) is int for k in ("passed", "failed", "ignored")),
                     "invalid_native_test_evidence")
        if value["status"] in TERMINAL:
            need(all(row["retired"] for row in value["containers"].values())
                 and all(row["removed"] for row in value["volumes"].values()), "terminal_resources_remain")
            need(not value.get("build") or value["build"]["confirmed"], "daemon_build_outcome_unknown")
        if value["status"] == "PASS":
            need(value.get("build") == {"intent": True, "confirmed": True}
                 and set(value["containers"]) == set(STAGES)
                 and set(value["volumes"]) == set(ROLES)
                 and all(type(row.get("exit_code")) is int and row["exit_code"] == 0
                         and row.get("start_intent") is True and row.get("logs") and row.get("test_evidence")
                         and row["terminal_observation"]["ExitCode"] == 0
                         and row["terminal_observation"].get("OOMKilled") is False
                         for row in value["containers"].values()), "native_execution_evidence_missing")


class Engine:
    def __init__(self):
        deadline = time.monotonic() + STARTUP_BUDGET
        self.binary = shutil.which("docker")
        need(self.binary is not None, "docker_cli_missing")
        # Supported Docker configuration is the selected CLI context. Ad hoc
        # host/TLS environment overrides cannot silently replace that context.
        need(not any(os.environ.get(k) for k in ("DOCKER_HOST", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_DEFAULT_PLATFORM", "BUILDX_BUILDER", "BUILDKIT_HOST", "DOCKER_BUILDKIT")),
             "docker_context_required")
        self.context = self.call(["context", "show"], timeout=self.remaining(deadline)).strip()
        need(re.fullmatch("[A-Za-z0-9_.-]{1,128}", self.context), "invalid_docker_context")
        context = json.loads(self.call(["context", "inspect", self.context], timeout=self.remaining(deadline)))
        need(len(context) == 1, "ambiguous_docker_context")
        endpoint = context[0]["Endpoints"]["docker"]["Host"]
        need(endpoint.startswith("unix:///") and "\n" not in endpoint,
             "local_docker_engine_required")
        # This lifecycle belongs to the maintained systemd Docker Engine. Other
        # local daemons cannot inherit its readiness or shutdown exclusion.
        need(endpoint in {"unix:///run/docker.sock", "unix:///var/run/docker.sock"},
             "managed_docker_socket_required")
        # Pin the endpoint resolved from supported configuration. Re-reading a
        # mutable context for each mutation could silently select another daemon.
        self.prefix = ["--host", endpoint]
        socket = self.unit("docker.socket", ("Listen",), deadline)
        # systemd reports a triggered socket as running while its service is
        # active. The same fixed listener and service/job identity gates apply
        # to both cold and warm entry.
        need(socket["SubState"] in {"listening", "running"}
             and {**socket, "SubState": "listening"} == {"Id": "docker.socket", "LoadState": "loaded",
                        "ActiveState": "active", "SubState": "listening",
                        "Listen": "/run/docker.sock (Stream)"}, "managed_docker_socket_unready")
        info = self.ready(deadline)
        need(info["OSType"] == "linux" and "desktop" not in info["OperatingSystem"].lower()
             and info["Architecture"] in {"x86_64", "amd64"}
             and isinstance(info["ID"], str) and 0 < len(info["ID"]) <= 256,
             "linux_docker_engine_required")
        self.identity = {"context": self.context, "endpoint": endpoint, "daemon": info["ID"],
                         "architecture": info["Architecture"]}

    @staticmethod
    def remaining(deadline):
        remaining = deadline - time.monotonic()
        need(remaining > 0, "docker_startup_timeout")
        return min(30, remaining)

    def unit(self, name, extra, deadline):
        fields = ("Id", "LoadState", "ActiveState", "SubState", *extra)
        args = ["/usr/bin/systemctl", "show", name]
        for field in fields:
            args += ["-p", field]
        raw = self.command(args, timeout=self.remaining(deadline))
        values = {}
        for line in raw.splitlines():
            key, separator, value = line.partition("=")
            need(separator and key in fields and key not in values, "systemd_state_unverified")
            values[key] = value
        need(set(values) == set(fields) and values["Id"] == name
             and values["LoadState"] == "loaded", "systemd_state_unverified")
        return values

    def service(self, deadline):
        value = self.unit("docker.service", ("MainPID", "ControlPID", "Job", "InvocationID", "Result"), deadline)
        need(re.fullmatch(r"[0-9]+", value["MainPID"])
             and re.fullmatch(r"[0-9]+", value["ControlPID"]), "systemd_state_unverified")
        return value

    @staticmethod
    def running(value):
        return (value["ActiveState"] == "active" and value["SubState"] == "running"
                and int(value["MainPID"]) > 0 and value["ControlPID"] == "0"
                and not value["Job"] and value["Result"] == "success"
                and re.fullmatch("[a-f0-9]{32}", value["InvocationID"]))

    def ready(self, deadline):
        # A released flock does not cancel a systemd stop job. Observe a
        # positively quiescent unit before one cold activation; never cancel a
        # job, restart the daemon, or activate again after an uncertain attempt.
        activated = False
        observed_invocation = None
        while True:
            before = self.service(deadline)
            if before["ActiveState"] == "failed":
                raise Hold("docker_service_failed")
            cold = (before["ActiveState"] == "inactive" and before["SubState"] == "dead"
                    and before["MainPID"] == before["ControlPID"] == "0"
                    and not before["Job"] and before["Result"] == "success")
            warm = self.running(before)
            if warm or (activated and before["ActiveState"] == "activating"):
                invocation = before["InvocationID"]
                need(re.fullmatch("[a-f0-9]{32}", invocation), "systemd_state_unverified")
                need(observed_invocation is None or observed_invocation == invocation,
                     "docker_service_restarted")
                observed_invocation = invocation
            need(not (activated and before["ActiveState"] == "deactivating"),
                 "docker_startup_interrupted")
            if cold or warm:
                need(not (cold and activated), "docker_startup_interrupted")
                activated = True
                try:
                    info = json.loads(self.call(["info", "--format", "{{json .}}"],
                                                selected=True, timeout=self.remaining(deadline)))
                except Hold as error:
                    # Only a bounded read can be retried within this same
                    # startup phase. Invalid data and lifecycle uncertainty deny.
                    if str(error) != "docker_command_timeout":
                        raise
                else:
                    after = self.service(deadline)
                    if self.running(after):
                        need(observed_invocation is None or observed_invocation == after["InvocationID"],
                             "docker_service_restarted")
                        need(not warm or (before["MainPID"], before["InvocationID"]) ==
                             (after["MainPID"], after["InvocationID"]), "docker_service_restarted")
                        self.service_identity = (after["MainPID"], after["InvocationID"])
                        self.remaining(deadline)
                        return info
            else:
                need(before["ActiveState"] in {"activating", "deactivating", "active", "inactive"},
                     "systemd_state_unverified")
            time.sleep(min(1, self.remaining(deadline)))

    def call(self, args, *, timeout=30, selected=False, input_file=None, logs=None):
        command = [self.binary, *(getattr(self, "prefix", []) if selected else []), *args]
        return self.command(command, timeout=timeout, input_file=input_file, logs=logs)

    def command(self, command, *, timeout=30, input_file=None, logs=None):
        outputs = []
        process = None
        deadline = time.monotonic() + timeout
        try:
            enable_subreaper()
            if logs:
                for path in logs:
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    outputs.append(os.fdopen(fd, "wb"))
            need(time.monotonic() < deadline, "docker_command_timeout")
            process = subprocess.Popen(command, stdin=input_file or subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       start_new_session=True)
            captured = bytearray()
            received = 0
            with selectors.DefaultSelector() as selector:
                for index, stream in enumerate((process.stdout, process.stderr)):
                    selector.register(stream, selectors.EVENT_READ, index)
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    need(remaining > 0, "docker_command_timeout")
                    for key, _ in selector.select(min(remaining, 1)):
                        chunk = os.read(key.fileobj.fileno(), 65536)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        received += len(chunk)
                        need(received <= (MAX_BYTES if outputs else 1024 * 1024), "command_output_limit")
                        if outputs:
                            outputs[key.data].write(chunk)
                        elif key.data == 0:
                            captured.extend(chunk)
            # Observe exit without reaping the session leader. Its retained PID
            # prevents group-ID reuse until all owned children are terminated.
            while True:
                exited = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if exited is not None:
                    break
                need(time.monotonic() < deadline, "docker_command_timeout")
                time.sleep(0.01)
            if outputs:
                for stream in outputs:
                    stream.flush()
                    os.fsync(stream.fileno())
                    need(stream.tell() <= MAX_BYTES, "command_output_limit")
            need(exited.si_code == os.CLD_EXITED and exited.si_status == 0, "docker_command_failed")
            return bytes(captured).decode("utf-8", errors="strict")
        except subprocess.TimeoutExpired:
            raise Hold("docker_command_timeout") from None
        finally:
            if process is not None:
                try:
                    retire_client_group(process)
                finally:
                    process.stdout.close()
                    process.stderr.close()
            for stream in outputs:
                stream.close()

    def run(self, args, **kwargs):
        return self.call(args, selected=True, **kwargs)

    def current(self, expected):
        service = self.service(time.monotonic() + 30)
        need(self.running(service) and (service["MainPID"], service["InvocationID"]) == self.service_identity,
             "docker_service_restarted")
        context = json.loads(self.call(["context", "inspect", self.context]))
        info = json.loads(self.run(["info", "--format", "{{json .}}"] ))
        actual = {"context": self.context, "endpoint": context[0]["Endpoints"]["docker"]["Host"],
                  "daemon": info["ID"], "architecture": info["Architecture"]}
        need(actual == expected, "docker_identity_changed")
        after = self.service(time.monotonic() + 30)
        need(self.running(after) and (after["MainPID"], after["InvocationID"]) == self.service_identity,
             "docker_service_restarted")

    def inspect(self, kind, identifier):
        rows = json.loads(self.run([kind, "inspect", identifier]))
        need(len(rows) == 1, "ambiguous_docker_object")
        return rows[0]


def enable_subreaper():
    # This dedicated ordinary driver owns only its Docker CLI children. Adopt
    # orphaned buildx descendants so successful group teardown includes reaping.
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.prctl(36, 1, 0, 0, 0) == 0, "client_subreaper_unavailable")
    need(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"), "client_pidfd_unavailable")
    need(not owned_children(), "prior_client_children_unretired")


def owned_children():
    return [int(value) for value in Path("/proc/self/task", str(os.getpid()), "children").read_text().split()]


def retire_client_group(process):
    deadline = time.monotonic() + 5
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        raise Hold("docker_client_retirement_unconfirmed") from None
    while True:
        # Escaped process groups are still descendants of this dedicated
        # subreaper. Bind their exact kernel identity before signalling, and
        # repeat as killed parents expose further adopted descendants.
        for child in owned_children():
            try:
                fd = os.pidfd_open(child)
            except ProcessLookupError:
                continue
            try:
                signal.pidfd_send_signal(fd, signal.SIGKILL)
            except ProcessLookupError:
                pass
            finally:
                os.close(fd)
            try:
                os.waitpid(child, os.WNOHANG)
            except ChildProcessError:
                pass
        try:
            while os.waitpid(-process.pid, os.WNOHANG)[0]:
                pass
        except ChildProcessError:
            pass
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            if not owned_children():
                return
        need(time.monotonic() < deadline, "docker_client_descendants_unconfirmed")
        time.sleep(0.01)


def source_directory(path):
    """Retain a directory reached without following any ancestor symlink."""
    path = Path(path)
    need(path.is_absolute() and ".." not in path.parts, "unsafe_source_path")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def source_manifest(root, consume=None):
    """Finite fd-relative traversal shared by capture and post-capture checks."""
    manifest = {}
    nodes, total = 3, 0  # Cargo.toml, Cargo.lock and crates root.

    def file(parent, name, relative):
        nonlocal total
        need(source_path_allowed(relative), "unexpected_source_input")
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            need(stat.S_ISREG(before.st_mode) and before.st_size <= MAX_BYTES, "source_not_regular")
            body = stream.read(MAX_BYTES + 1)
            after = os.fstat(stream.fileno())
            need((before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                 == (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                 "source_changed_during_capture")
        total += len(body)
        need(total <= MAX_BYTES, "source_context_limit")
        mode = 0o755 if before.st_mode & 0o111 else 0o644
        manifest[relative] = {"sha256": digest(body), "size": len(body), "mode": mode}
        if consume is not None:
            consume(relative, body, mode)

    def directory(fd, prefix, depth):
        nonlocal nodes
        need(depth <= SOURCE_DEPTH, "source_depth_limit")
        names = []
        with os.scandir(fd) as entries:
            for entry in entries:
                nodes += 1
                need(nodes <= SOURCE_NODES, "source_node_limit")
                names.append(entry.name)
        for name in sorted(names):  # The list is already bounded above.
            if name == "__pycache__" or name.endswith(".pyc"):
                continue
            relative = prefix + "/" + name
            need(len(relative) <= 4096, "source_path_limit")
            need(source_path_allowed(relative), "unexpected_source_input")
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            need(not stat.S_ISLNK(info.st_mode), "source_symlink_denied")
            if stat.S_ISDIR(info.st_mode):
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                dir_fd=fd)
                try:
                    directory(child, relative, depth + 1)
                finally:
                    os.close(child)
            else:
                file(fd, name, relative)

    fd = source_directory(root)
    try:
        file(fd, "Cargo.toml", "Cargo.toml")
        file(fd, "Cargo.lock", "Cargo.lock")
        child = os.open("crates", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK,
                        dir_fd=fd)
        try:
            directory(child, "crates", 1)
        finally:
            os.close(child)
    finally:
        os.close(fd)
    return manifest


def source_snapshot(root, destination):
    """Build only captured bytes; source recheck does not claim commit coherence."""
    with open(destination, "xb") as output:
        os.chmod(destination, 0o600)
        with tarfile.open(fileobj=output, mode="w") as archive:
            def add(relative, body, mode):
                member = tarfile.TarInfo(relative)
                member.size, member.mode = len(body), mode
                archive.addfile(member, io.BytesIO(body))
            manifest = source_manifest(root, add)
        output.flush()
        os.fsync(output.fileno())
    fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    need(source_manifest(root) == manifest, "source_changed_after_capture")
    return digest(destination.read_bytes()), manifest


def native_test_evidence(stage, stdout):
    """Validate the final OUTER libtest result; original includes a child test."""
    need(len(stdout) <= MAX_BYTES, "native_output_limit")
    lines = stdout.decode("utf-8", errors="strict").splitlines()
    while lines and not lines[-1]:
        lines.pop()
    need(lines and re.fullmatch(
        r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in [0-9]+\.[0-9]+s",
        lines[-1]), "native_test_summary_missing")
    summaries = [i for i, line in enumerate(lines) if line.startswith("test result:")]
    names = [i for i, line in enumerate(lines) if line == "test " + NATIVE_TEST + " ... ok"]
    need(names and names[-1] < len(lines) - 1
         and (len(summaries) == 1 or names[-1] > summaries[-2]), "native_named_test_missing")
    positions = []
    for marker in STAGE_MARKERS[stage]:
        matches = [i for i, line in enumerate(lines) if line.startswith(marker)]
        need(len(matches) == 1 and matches[0] < names[-1], "native_stage_marker_missing")
        positions.append(matches[0])
    need(positions == sorted(positions), "native_stage_marker_order")
    return {"test": NATIVE_TEST, "passed": 1, "failed": 0, "ignored": 0,
            "stage": stage, "markers": list(STAGE_MARKERS[stage])}


class Fixture:
    def __init__(self, journal, engine, state):
        self.journal, self.engine, self.state = journal, engine, state

    def save(self):
        self.journal.save(self.state)

    def check_engine(self):
        need(not getattr(self.journal, "failed", False), "journal_durability_unconfirmed")
        if isinstance(self.journal, Journal):
            self.journal.check_lock()
        self.engine.current(self.state["engine"])

    def labels(self, role, *, image=False):
        labels = {LABEL: self.state["run"], LABEL + ".role": role,
                  LABEL + ".source": self.state["source"]}
        if not image:
            return labels
        # Docker merges immutable image labels with create-time labels. Derive
        # the full expected set from the journaled image ID, never from the
        # container being considered for adoption/retirement.
        actual = self.engine.inspect("image", self.state["image"])
        need(actual["Id"] == self.state["image"], "image_identity_changed")
        inherited = actual["Config"].get("Labels")
        if inherited is None:
            inherited = {}
        need(type(inherited) is dict and all(type(k) is str and type(v) is str
                                            for k, v in inherited.items()), "image_labels_invalid")
        need(not any(k == LABEL or k.startswith(LABEL + ".") for k in inherited),
             "image_fixture_label_conflict")
        return {**inherited, **labels}

    def name(self, role):
        return PREFIX + "-" + self.state["run"] + "-" + role

    def volume(self, role):
        row = self.state["volumes"][role]
        need(row["name"] == self.name(role), "volume_name_changed")
        actual = self.engine.inspect("volume", row["name"])
        need(actual["Name"] == row["name"] and actual["Labels"] == self.labels(role)
             and actual["Driver"] == "local" and not actual.get("Options"), "volume_identity_changed")
        identity = {k: actual.get(k) for k in ("Name", "CreatedAt", "Mountpoint", "Driver", "Labels", "Options")}
        need(identity["CreatedAt"] and identity["Mountpoint"], "volume_identity_incomplete")
        if row["identity"] is None:
            row["identity"] = identity
            self.save()
        need(identity == row["identity"], "volume_replaced")
        return row

    def container(self, stage):
        row = self.state["containers"][stage]
        need(row["name"] == self.name(stage), "container_name_changed")
        expected_labels = self.labels(stage, image=True)
        actual = self.engine.inspect("container", row["id"] or row["name"])
        need(re.fullmatch("[a-f0-9]{64}", actual["Id"]), "invalid_container_id")
        need(actual["Name"] == "/" + row["name"]
             and actual["Config"]["Labels"] == expected_labels
             and actual["Image"] == self.state["image"]
             and actual["Config"]["Entrypoint"] == [ENTRYPOINT]
             and actual["Config"]["Cmd"] == ["--nocapture"]
             and not actual["Config"].get("Tty")
             and actual["HostConfig"]["NetworkMode"] == "none"
             and actual["HostConfig"]["RestartPolicy"]["Name"] == "no"
             and not actual["HostConfig"].get("AutoRemove"), "container_identity_changed")
        mounts = sorted((m["Name"], m["Destination"], not m["RW"])
                        for m in actual["Mounts"] if m["Type"] == "volume")
        expected = sorted((self.name(role), path, readonly) for role, path, readonly in MOUNTS[stage])
        need(len(actual["Mounts"]) == len(expected) and mounts == expected, "container_mounts_changed")
        if row["id"] is None:
            row["id"] = actual["Id"]
            self.save()
        need(row["id"] == actual["Id"], "container_replaced")
        return actual

    def retire(self, stage):
        row = self.state["containers"][stage]
        if row["retired"]:
            return
        self.check_engine()
        actual = self.container(stage)
        if actual["State"]["Running"]:
            try:
                self.engine.run(["stop", "--time", "10", row["id"]], timeout=20)
            except Hold:
                self.check_engine()
                if self.container(stage)["State"]["Running"]:
                    self.engine.run(["kill", row["id"]], timeout=20)
            self.engine.run(["wait", row["id"]], timeout=20)
        actual = self.container(stage)
        state = actual["State"]
        need(not state["Running"] and not state["Paused"] and not state["Restarting"]
             and not state["Dead"] and state["Pid"] == 0
             and state["Status"] in {"created", "exited"}, "container_not_terminal")
        # Removal closes future start races on this exact ID. Merely seeing
        # Running=false is insufficient for handoff. Lost removal responses HOLD.
        row["terminal_observation"] = state
        row["removal_intent"] = True
        self.save()
        self.check_engine()
        need(self.engine.run(["rm", row["id"]]).strip() == row["id"], "container_removal_uncertain")
        need(not self.engine.run(["container", "ls", "-a", "--no-trunc", "--filter",
                                  "id=" + row["id"], "--format", "{{.ID}}"] ).strip(),
             "container_remains")
        row["retired"] = True
        self.save()

    def reconcile(self):
        self.state["status"] = "HOLD"
        self.save()
        self.check_engine()
        need(not self.state.get("build") or self.state["build"].get("confirmed") is True,
             "daemon_build_outcome_unknown")
        for stage in STAGES:
            if stage in self.state["containers"]:
                self.retire(stage)
        need(all(row["retired"] for row in self.state["containers"].values()), "handoff_before_retirement")
        for role in ROLES:
            row = self.state["volumes"].get(role)
            if row is None or row["removed"]:
                continue
            self.check_engine()
            self.volume(role)
            row["removal_intent"] = True
            self.save()
            need(self.engine.run(["volume", "rm", row["name"]]).strip() == row["name"],
                 "volume_removal_uncertain")
            need(not self.engine.run(["volume", "ls", "--filter", "name=^" + row["name"] + "$",
                                      "--format", "{{.Name}}"] ).strip(), "volume_remains")
            row["removed"] = True
            self.save()
        self.state["status"] = "RETIRED_FAILED"
        self.save()

    def execute(self, run_directory):
        self.check_engine()
        self.labels("original", image=True)  # Reject unusable images before resource creation.
        for role in ROLES:
            self.check_engine()
            row = {"name": self.name(role), "identity": None, "removed": False}
            self.state["volumes"][role] = row
            self.save()  # Intent precedes any Docker creation.
            args = ["volume", "create"]
            for key, value in self.labels(role).items():
                args += ["--label", key + "=" + value]
            self.engine.run([*args, row["name"]])
            self.volume(role)
        for stage in STAGES:
            need(all(row["retired"] and row.get("exit_code") == 0
                     for row in self.state["containers"].values()), "handoff_before_retirement")
            self.check_engine()
            print("Running native fixture stage: " + stage, flush=True)
            for role, _, _ in MOUNTS[stage]:
                self.volume(role)
            row = {"name": self.name(stage), "id": None, "retired": False}
            self.state["containers"][stage] = row
            self.save()
            args = ["create", "--name", row["name"], "--network", "none", "--cpus", "2",
                    "--memory", "2g", "--memory-swap", "2g", "--pids-limit", "256",
                    "--restart", "no", "--platform", PLATFORM, "--entrypoint", ENTRYPOINT]
            for key, value in self.labels(stage).items():
                args += ["--label", key + "=" + value]
            for role, path, readonly in MOUNTS[stage]:
                args += ["--mount", "type=volume,src=" + self.name(role) + ",dst=" + path
                         + (",readonly" if readonly else "")]
            if stage != "original":
                args += ["--env", "REVEALFLEET_NATIVE_SERVICE_" + stage.upper() + "=1"]
            self.engine.run([*args, self.state["image"], "--nocapture"])
            self.container(stage)
            row["start_intent"] = True
            self.save()
            self.check_engine()
            self.engine.run(["start", row["id"]])
            original_exit = self.engine.run(["wait", row["id"]], timeout=180).strip()
            need(re.fullmatch("[0-9]{1,3}", original_exit), "missing_original_exit_status")
            row["exit_code"] = int(original_exit)
            self.save()
            actual = self.container(stage)
            need(actual["State"]["ExitCode"] == row["exit_code"]
                 and not actual["State"].get("OOMKilled"), "fixture_exit_mismatch")
            logs = tuple(run_directory / (stage + suffix) for suffix in (".stdout", ".stderr"))
            self.engine.run(["logs", row["id"]], logs=logs)
            row["logs"] = {path.name: digest(path.read_bytes()) for path in logs}
            row["test_evidence"] = native_test_evidence(stage, logs[0].read_bytes())
            self.save()
            self.retire(stage)
            need(row["exit_code"] == 0, "native_fixture_failed")
        self.reconcile()
        self.state["status"] = "PASS"
        self.save()


def interrupted(_signum, _frame):
    raise Hold("driver_interrupted")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    need(args in ([], ["run"], ["reconcile"]), "expected_run_or_reconcile")
    journal = Journal(state_directory())
    fixture = None
    startup_recorded = False
    try:
        state = journal.load()
        if args == ["reconcile"] and (not state or state["status"] in TERMINAL):
            if state:
                journal.save(state)  # Fully validate old receipts before projecting release.
            print("No unresolved fixture journal.")
            return 0
        if state and state["status"] not in TERMINAL:
            if state["engine"] is None:
                # Full schema validation proves there was no source/build or
                # fixture-object intent. Retire that empty startup record even
                # if Docker or the installed helper is currently unavailable.
                # Never bind it to a replacement daemon or resume its stages.
                state["status"] = "RETIRED_FAILED"
                journal.save(state)
                print("Empty pre-effect startup retired; this reconciliation invoked no engine or fixture stages.")
                return 2
            check_native_retention()
            engine = Engine()
            fixture = Fixture(journal, engine, state)
            fixture.reconcile()
            print("Original fixture retired; no test stages were resumed. Run again for a new validation.")
            return 2
        check_native_retention()
        run = secrets.token_hex(16)
        directory = journal.directory / run
        if state:
            archive = journal.directory / (state["run"] + ".json")
            if archive.exists():
                need(not archive.is_symlink() and archive.read_bytes() == journal.original,
                     "historical_receipt_changed")
            else:
                with open(archive, "xb") as stream:
                    os.chmod(archive, 0o600)
                    stream.write(journal.original)
                    stream.flush()
                    os.fsync(stream.fileno())
        state = {"schema": 2, "fixture": "revvault-native-service-custody", "run": run,
                 "status": "HOLD", "engine": None, "source": None, "image": None,
                 "containers": {}, "volumes": {}, "provider_admission": "held"}
        # The maintained idle owner sees durable retention before any command
        # can activate the socket. No build/source/volume/container effects yet.
        journal.save(state)
        startup_recorded = True
        engine = Engine()
        state["engine"] = engine.identity
        journal.save(state)
        directory.mkdir(mode=0o700)
        fixture = Fixture(journal, engine, state)
        snapshot = directory / "source.tar"
        state["source"], state["source_manifest"] = source_snapshot(ROOT, snapshot)
        fixture.save()
        iid = directory / "image-id"
        state["build"] = {"intent": True, "confirmed": False}
        fixture.save()
        fixture.check_engine()
        print("Building the captured native fixture source.", flush=True)
        with open(snapshot, "rb") as stream:
            engine.run(["build", "--builder", "default", "--platform", PLATFORM,
                        "--iidfile", str(iid), "-f", DOCKERFILE, "-"], timeout=1800,
                       input_file=stream, logs=(directory / "build.stdout", directory / "build.stderr"))
        image = iid.read_text().strip()
        need(re.fullmatch("sha256:[a-f0-9]{64}", image), "invalid_fixture_image")
        built = engine.inspect("image", image)
        fixture.check_engine()
        need(built["Id"] == image and built["Os"] == "linux" and built["Architecture"] == "amd64",
             "fixture_image_platform_or_identity_changed")
        state["image"] = image
        state["build"]["confirmed"] = True
        fixture.save()
        fixture.execute(directory)
        print("PASS: native custody, replacement and independent restore; original containers retired.")
        return 0
    except (Hold, OSError, ValueError, KeyError) as error:
        reason = str(error) if isinstance(error, Hold) else "driver_io_or_data_error"
        if fixture:
            fixture.state["status"] = "HOLD"
            fixture.state["reason"] = reason
            try:
                fixture.save()
            except (Hold, OSError, ValueError, KeyError):
                print("HOLD: original failure=" + reason + "; journal durability unconfirmed; no cleanup attempted.", file=sys.stderr)
                return 1
            try:
                fixture.reconcile()
            except (Hold, OSError, ValueError, KeyError):
                pass  # Original HOLD persists; no success/removal is inferred.
        if journal.failed:
            detail = "journal durability unconfirmed; no cleanup attempted."
        elif fixture:
            detail = "native fixture did not complete; retained lifecycle journal."
        elif startup_recorded:
            detail = "startup did not complete; retained pre-effect lifecycle journal; no fixture resources requested."
        elif journal.original is not None:
            detail = "preflight did not complete; existing lifecycle journal unchanged."
        else:
            detail = "preflight did not complete; no fixture resources requested."
        print("HOLD: " + reason + "; " + detail, file=sys.stderr)
        return 1
    finally:
        journal.close()


if __name__ == "__main__":
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, interrupted)
    try:
        sys.exit(main())
    except (Hold, OSError, ValueError, KeyError):
        print("HOLD: fixture preflight failed; no new native run authorized.", file=sys.stderr)
        sys.exit(1)
