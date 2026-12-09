# DEV ONLY. Drives `hsulab connect machine add` (no flags) on a pseudo-terminal, the way a person at a keyboard would:
# it answers the TTY prompts, records everything the program prints, and can send SIGINT to the process group
# at a chosen prompt. Usage: pty_guided.py SCENARIO   (the transcript goes to stdout)
#   happy     this computer, default name, enrolls
#   collide   this computer; the default name is taken (machine-a), so -2 is suggested and accepted
#   ctrlc     this computer; Ctrl-C at the sudo password prompt
import os
import pty
import re
import select
import signal
import sys
import time

scenario = sys.argv[1]
argv = ["hsulab", "connect", "machine", "add"]
# Each step: (text to wait for, what to send). A send of None means "send SIGINT to the process group".
steps = {
    "happy": [("要加入哪台", "1\n"), ("機器名稱 (", "\n"), ("已加入", None)],
    "collide": [("要加入哪台", "1\n"), ("已被使用，建議 machine-a-2", None), ("機器名稱 (machine-a-2)", "\n"), ("已加入 machine-a-2", None)],
    "ctrlc": [("要加入哪台", "1\n"), ("機器名稱 (", "\n"), ("password for", "INT")],
}[scenario]

pid, fd = pty.fork()
if pid == 0:
    os.execvp(argv[0], argv)

out = b""
step = 0
sent_at = []
deadline = time.time() + 240
while time.time() < deadline:
    if step < len(steps) and steps[step][0].encode() in out:
        want, send = steps[step]
        if send == "INT":
            os.killpg(os.getpgid(pid), signal.SIGINT)
            sent_at.append("SIGINT sent to the process group at: " + want)
        elif send is None:
            pass  # waiting only: the scenario expects this text, and the program must print it
        else:
            os.write(fd, send.encode())
        step += 1
        continue
    ready, _, _ = select.select([fd], [], [], 0.5)
    if not ready:
        continue
    try:
        data = os.read(fd, 4096)
    except OSError:
        break
    if not data:
        break
    out += data
_, status = os.waitpid(pid, 0)
code = os.waitstatus_to_exitcode(status)
text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", out.decode(errors="replace"))
sys.stdout.write(f"$ hsulab connect machine add   (scenario {scenario}, driven on a pseudo-terminal)\n")
sys.stdout.write(text)
for line in sent_at:
    sys.stdout.write(f"\n[driver] {line}\n")
sys.stdout.write(f"\n[driver] exit status {code}\n")
# Every expected prompt or message appeared, in order.
missing = [w for w, _ in steps[step:]]
if missing:
    sys.stderr.write(f"pty_guided: never saw {missing!r}\n")
    sys.exit(2)
sys.exit(code)
