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


class Journal:
    def __init__(self, directory):
        self.directory = directory
        private_directory(directory)
        self.path = directory / "current.json"
        self.failed = False
        self.lock = os.open(directory / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        info = os.fstat(self.lock)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
             and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600, "unsafe_lock")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self.lock)
            raise Hold("fixture_already_owned") from None
        try:
            self.original = self.read()
        except BaseException:
            os.close(self.lock)
            raise

    def close(self):
        os.close(self.lock)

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
        need(self.read() == self.original, "journal_compare_and_swap_failed")
        body = canonical(value)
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
        need(canonical(value) == self.original and value.get("schema") == 1
             and value.get("fixture") == "revvault-native-service-custody"
             and re.fullmatch("[a-f0-9]{32}", value.get("run", "")), "invalid_journal")
        need(set(value) <= {"schema", "fixture", "run", "status", "engine", "source", "image",
                            "containers", "volumes", "provider_admission", "reason", "build", "source_manifest"}
             and value["status"] in TERMINAL | {"HOLD"}
             and value["provider_admission"] == "held", "invalid_journal_scope")
        need(set(value["engine"]) == {"context", "endpoint", "daemon", "architecture"}
             and all(isinstance(v, str) and 0 < len(v) <= 4096 for v in value["engine"].values()),
             "invalid_engine_binding")
        need(value["source"] is None or re.fullmatch("[a-f0-9]{64}", value["source"]), "invalid_source_binding")
        need(value["image"] is None or re.fullmatch("sha256:[a-f0-9]{64}", value["image"]), "invalid_image_binding")
        if "build" in value:
            need(set(value["build"]) == {"intent", "confirmed"}
                 and value["build"]["intent"] is True and type(value["build"]["confirmed"]) is bool,
                 "invalid_build_record")
        need(set(value["volumes"]) <= set(ROLES) and set(value["containers"]) <= set(STAGES),
             "invalid_fixture_objects")
        for role, row in value["volumes"].items():
            need(row["name"] == PREFIX + "-" + value["run"] + "-" + role
                 and type(row["removed"]) is bool, "invalid_volume_record")
        for stage, row in value["containers"].items():
            need(value["image"] and value["source"]
                 and row["name"] == PREFIX + "-" + value["run"] + "-" + stage
                 and (row["id"] is None or re.fullmatch("[a-f0-9]{64}", row["id"]))
                 and type(row["retired"]) is bool, "invalid_container_record")
            need(not row["retired"] or (row["id"] and row.get("removal_intent") is True
                                       and row.get("terminal_observation")), "retirement_evidence_missing")
        if value["status"] in TERMINAL:
            need(all(row["retired"] for row in value["containers"].values())
                 and all(row["removed"] for row in value["volumes"].values()), "terminal_resources_remain")
            need(not value.get("build") or value["build"]["confirmed"], "daemon_build_outcome_unknown")
        if value["status"] == "PASS":
            need(set(value["containers"]) == set(STAGES)
                 and all(row.get("exit_code") == 0 and row.get("logs") and row.get("test_evidence")
                         for row in value["containers"].values()), "native_execution_evidence_missing")
        return value


class Engine:
    def __init__(self):
        self.binary = shutil.which("docker")
        need(self.binary is not None, "docker_cli_missing")
        # Supported Docker configuration is the selected CLI context. Ad hoc
        # host/TLS environment overrides cannot silently replace that context.
        need(not any(os.environ.get(k) for k in ("DOCKER_HOST", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_DEFAULT_PLATFORM", "BUILDX_BUILDER", "BUILDKIT_HOST", "DOCKER_BUILDKIT")),
             "docker_context_required")
        self.context = self.call(["context", "show"]).strip()
        need(re.fullmatch("[A-Za-z0-9_.-]{1,128}", self.context), "invalid_docker_context")
        context = json.loads(self.call(["context", "inspect", self.context]))
        need(len(context) == 1, "ambiguous_docker_context")
        endpoint = context[0]["Endpoints"]["docker"]["Host"]
        need(endpoint.startswith("unix:///") and "\n" not in endpoint,
             "local_docker_engine_required")
        # Pin the endpoint resolved from supported configuration. Re-reading a
        # mutable context for each mutation could silently select another daemon.
        self.prefix = ["--host", endpoint]
        info = json.loads(self.call(["info", "--format", "{{json .}}"], selected=True))
        need(info["OSType"] == "linux" and "desktop" not in info["OperatingSystem"].lower()
             and info["Architecture"] in {"x86_64", "amd64"}
             and isinstance(info["ID"], str) and 0 < len(info["ID"]) <= 256,
             "linux_docker_engine_required")
        self.identity = {"context": self.context, "endpoint": endpoint, "daemon": info["ID"],
                         "architecture": info["Architecture"]}

    def call(self, args, *, timeout=30, selected=False, input_file=None, logs=None):
        command = [self.binary, *(getattr(self, "prefix", []) if selected else []), *args]
        outputs = []
        process = None
        try:
            enable_subreaper()
            if logs:
                for path in logs:
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    outputs.append(os.fdopen(fd, "wb"))
            process = subprocess.Popen(command, stdin=input_file or subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       start_new_session=True)
            deadline = time.monotonic() + timeout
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
        context = json.loads(self.call(["context", "inspect", self.context]))
        info = json.loads(self.run(["info", "--format", "{{json .}}"] ))
        actual = {"context": self.context, "endpoint": context[0]["Endpoints"]["docker"]["Host"],
                  "daemon": info["ID"], "architecture": info["Architecture"]}
        need(actual == expected, "docker_identity_changed")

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
            need(name not in {"target", ".git", "node_modules"}
                 and not name.startswith(".env")
                 and Path(name).suffix not in {".age", ".pem", ".key"}, "unexpected_source_input")
            relative = prefix + "/" + name
            need(len(relative) <= 4096, "source_path_limit")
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
        self.engine.current(self.state["engine"])

    def labels(self, role):
        return {LABEL: self.state["run"], LABEL + ".role": role,
                LABEL + ".source": self.state["source"]}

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
        actual = self.engine.inspect("container", row["id"] or row["name"])
        need(re.fullmatch("[a-f0-9]{64}", actual["Id"]), "invalid_container_id")
        need(actual["Name"] == "/" + row["name"]
             and actual["Config"]["Labels"] == self.labels(stage)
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
    try:
        state = journal.load()
        engine = Engine()
        if state and state["status"] not in TERMINAL:
            fixture = Fixture(journal, engine, state)
            fixture.reconcile()
            print("Original fixture retired; no test stages were resumed. Run again for a new validation.")
            return 2
        if args == ["reconcile"]:
            print("No unresolved fixture journal.")
            return 0
        run = secrets.token_hex(16)
        directory = journal.directory / run
        directory.mkdir(mode=0o700)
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
        state = {"schema": 1, "fixture": "revvault-native-service-custody", "run": run,
                 "status": "HOLD", "engine": engine.identity, "source": None, "image": None,
                 "containers": {}, "volumes": {}, "provider_admission": "held"}
        journal.save(state)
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
