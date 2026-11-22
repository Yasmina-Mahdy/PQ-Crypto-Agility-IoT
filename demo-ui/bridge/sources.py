"""Line sources: each runs in its own thread and calls sink(src, line) for every line. Standard library only.

    FileTail(src, path, follow=True)                  a local file (tail -F semantics: waits for it, follows it)
    SSHTail(src, host, path, user=None, port=None)    ssh HOST tail -n +1 -F PATH
    DirWatch(src, path, glob, host=None, user=None)   new files in a directory (JEV label-N.log), each sent whole
    Command(src, argv)                                 a subprocess's stdout+stderr (e.g. a local gateway)

from_config(name, cfg) builds one from a topology.json "sources" entry.
"""
import fnmatch
import os
import shlex
import subprocess
import threading
import time


class _Source:
    def __init__(self, src):
        self.src = src
        self.stop_flag = threading.Event()
        self.thread = None
        self.error = None

    def start(self, sink):
        self.thread = threading.Thread(target=self._run_safe, args=(sink,), daemon=True, name="src-" + self.src)
        self.thread.start()
        return self

    def stop(self):
        self.stop_flag.set()

    def _run_safe(self, sink):
        try:
            self.run(sink)
        except Exception as e:  # a source failing must not kill the bridge
            self.error = str(e)
            sink("bridge", "[BRIDGE] source %s stopped: %s" % (self.src, e))


class FileTail(_Source):
    def __init__(self, src, path, follow=True, poll=0.05):
        super().__init__(src)
        self.path, self.follow, self.poll = path, follow, poll

    def run(self, sink):
        f = None
        ino = None
        buf = ""
        while not self.stop_flag.is_set():
            if f is None:
                try:
                    f = open(self.path, "r", encoding="utf-8", errors="replace", newline="")
                    ino = os.fstat(f.fileno()).st_ino
                except OSError:
                    if not self.follow:
                        return
                    time.sleep(0.2)
                    continue
            chunk = f.read()
            if chunk:
                buf += chunk
                *lines, buf = buf.split("\n")
                for ln in lines:
                    sink(self.src, ln)
                continue
            if not self.follow:
                if buf:
                    sink(self.src, buf)
                return
            try:   # rotated or truncated: reopen
                st = os.stat(self.path)
                if st.st_ino != ino or st.st_size < f.tell():
                    f.close()
                    f = None
                    continue
            except OSError:
                pass
            time.sleep(self.poll)


class Command(_Source):
    def __init__(self, src, argv):
        super().__init__(src)
        self.argv = argv if isinstance(argv, list) else shlex.split(argv)
        self.proc = None

    def run(self, sink):
        self.proc = subprocess.Popen(self.argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                     bufsize=1, text=True, encoding="utf-8", errors="replace")
        for ln in self.proc.stdout:
            if self.stop_flag.is_set():
                break
            sink(self.src, ln.rstrip("\n"))
        self.proc.wait()

    def stop(self):
        super().stop()
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()


def _ssh_argv(host, user=None, port=None, key=None):
    argv = ["ssh", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=5", "-o", "ConnectTimeout=5"]
    if port:
        argv += ["-p", str(port)]
    if key:
        argv += ["-i", key]
    argv.append(("%s@%s" % (user, host)) if user else host)
    return argv


class SSHTail(Command):
    """ssh HOST tail -n +1 -F PATH; reconnects if the connection drops."""

    def __init__(self, src, host, path, user=None, port=None, key=None, from_start=True):
        cmd = "tail -n %s -F %s" % ("+1" if from_start else "0", shlex.quote(path))
        super().__init__(src, _ssh_argv(host, user, port, key) + [cmd])

    def run(self, sink):
        while not self.stop_flag.is_set():
            super().run(sink)
            if self.stop_flag.is_set():
                break
            sink("bridge", "[BRIDGE] %s: ssh ended, reconnecting in 2 s" % self.src)
            time.sleep(2)
            # do not replay the whole file again after a reconnect
            self.argv[-1] = self.argv[-1].replace("tail -n +1", "tail -n 0")


class DirWatch(_Source):
    """New files matching glob in a (local or ssh) directory: each file's lines are sent once, when it appears."""

    def __init__(self, src, path, pattern, host=None, user=None, port=None, key=None, period=0.5):
        super().__init__(src)
        self.path, self.pattern, self.period = path, pattern, period
        self.ssh = _ssh_argv(host, user, port, key) if host else None
        self.seen = set()

    def _list(self):
        if not self.ssh:
            try:
                return sorted(f for f in os.listdir(self.path) if fnmatch.fnmatch(f, self.pattern))
            except OSError:
                return []
        out = subprocess.run(self.ssh + ["ls -1 %s 2>/dev/null" % shlex.quote(self.path)], capture_output=True, text=True,
                             timeout=10).stdout
        return sorted(f for f in out.split() if fnmatch.fnmatch(f, self.pattern))

    def _read(self, name):
        p = os.path.join(self.path, name) if not self.ssh else self.path.rstrip("/") + "/" + name
        if not self.ssh:
            with open(p, encoding="utf-8", errors="replace") as f:
                return f.read()
        return subprocess.run(self.ssh + ["cat %s" % shlex.quote(p)], capture_output=True, text=True, timeout=10).stdout

    def run(self, sink):
        self.seen = set(self._list())          # only files that appear after the start
        while not self.stop_flag.is_set():
            for name in self._list():
                if name in self.seen:
                    continue
                time.sleep(0.2)                # let the writer finish
                self.seen.add(name)
                for ln in self._read(name).splitlines():
                    sink(self.src, ln)
            time.sleep(self.period)


def from_config(name, cfg):
    k = cfg.get("kind", "file")
    if k == "file":
        return FileTail(name, cfg["path"])
    if k == "ssh":
        return SSHTail(name, cfg["host"], cfg["path"], cfg.get("user"), cfg.get("port"), cfg.get("key"))
    if k == "cmd":
        return Command(name, cfg["argv"])
    if k == "dir":
        return DirWatch(name, cfg["path"], cfg.get("glob", "*"))
    if k == "ssh-dir":
        return DirWatch(name, cfg["path"], cfg.get("glob", "*"), cfg["host"], cfg.get("user"), cfg.get("port"), cfg.get("key"))
    raise ValueError("unknown source kind %r for %s" % (k, name))
