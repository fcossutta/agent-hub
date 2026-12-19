"""Pure-Python RFC 6455 WebSocket codec and async PTY <-> tmux bridge."""
from __future__ import annotations

import asyncio
import base64
import fcntl
import hashlib
import json
import os
import signal
import pty
import struct
import subprocess
import termios

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BIN = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA


def accept_key(sec_ws_key: str) -> str:
    digest = hashlib.sha1((sec_ws_key.strip() + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def encode_frame(payload: bytes, opcode: int = OP_TEXT) -> bytes:
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    return bytes(header) + payload


async def read_frame(reader: asyncio.StreamReader, max_bytes: int = 1_048_576) -> tuple[int, bytes] | None:
    """Read one RFC 6455 frame. Returns (opcode, payload) or None on EOF."""
    try:
        head = await reader.readexactly(2)
    except asyncio.IncompleteReadError:
        return None
    b1, b2 = head[0], head[1]
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    if length > max_bytes:
        raise ValueError(f"websocket frame too large: {length}")
    mask_key = await reader.readexactly(4) if masked else b""
    data = await reader.readexactly(length) if length else b""
    if masked and data:
        data = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
    return opcode, data


def set_pty_size(fd: int, cols: int, rows: int) -> None:
    cols = max(20, min(int(cols), 500))
    rows = max(5, min(int(rows), 200))
    winsize = struct.pack("HHHH", rows, cols, 0, 0)
    try:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
    except OSError:
        pass


async def bridge_tmux_websocket(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    tmux_argv: list[str],
    *,
    cleanup_argv: list[str] | None = None,
    cols: int = 120,
    rows: int = 36,
) -> None:
    """Attach a real PTY running `tmux attach-session` to an upgraded WebSocket."""
    master_fd, slave_fd = pty.openpty()
    set_pty_size(master_fd, cols, rows)

    env = dict(os.environ)
    env["TERM"] = "xterm-256color"
    env.setdefault("LANG", "en_US.UTF-8")

    proc = subprocess.Popen(
        tmux_argv,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        start_new_session=True,
        env=env,
        close_fds=True,
    )
    os.close(slave_fd)

    loop = asyncio.get_running_loop()
    out_q: asyncio.Queue[bytes | None] = asyncio.Queue(maxsize=256)

    def _on_pty_readable() -> None:
        try:
            chunk = os.read(master_fd, 16384)
        except OSError:
            chunk = b""
        if not chunk:
            loop.remove_reader(master_fd)
            try:
                out_q.put_nowait(None)
            except asyncio.QueueFull:
                pass
            return
        try:
            out_q.put_nowait(chunk)
        except asyncio.QueueFull:
            # Drop oldest if browser is severely stalled so PTY never deadlocks
            try:
                out_q.get_nowait()
                out_q.put_nowait(chunk)
            except asyncio.QueueEmpty:
                pass

    loop.add_reader(master_fd, _on_pty_readable)

    async def pty_to_ws() -> None:
        while True:
            chunk = await out_q.get()
            if chunk is None:
                break
            writer.write(encode_frame(chunk, OP_BIN))
            await writer.drain()

    async def ws_to_pty() -> None:
        while True:
            frame = await read_frame(reader)
            if frame is None:
                break
            opcode, payload = frame
            if opcode == OP_CLOSE:
                writer.write(encode_frame(b"", OP_CLOSE))
                await writer.drain()
                break
            if opcode == OP_PING:
                writer.write(encode_frame(payload, OP_PONG))
                await writer.drain()
                continue
            if opcode == OP_TEXT:
                # Control messages are JSON objects starting with '{'
                if payload.startswith(b"{"):
                    try:
                        ctrl = json.loads(payload.decode("utf-8"))
                        if isinstance(ctrl, dict) and ctrl.get("type") == "resize":
                            set_pty_size(master_fd, ctrl.get("cols", cols), ctrl.get("rows", rows))
                            # The tmux client has no controlling tty (start_new_session), so the kernel
                            # sends it no SIGWINCH: without this it keeps its first size, and a pane that
                            # shrinks shows wrapped, overdrawn lines (the agent redraws for the old width).
                            try:
                                proc.send_signal(signal.SIGWINCH)
                            except (ProcessLookupError, OSError):
                                pass
                            continue
                        if isinstance(ctrl, dict) and ctrl.get("type") == "input":
                            os.write(master_fd, str(ctrl.get("data", "")).encode("utf-8"))
                            continue
                    except (ValueError, OSError):
                        pass
                try:
                    os.write(master_fd, payload)
                except OSError:
                    break
            elif opcode == OP_BIN:
                try:
                    os.write(master_fd, payload)
                except OSError:
                    break

    t_out = asyncio.create_task(pty_to_ws())
    t_in = asyncio.create_task(ws_to_pty())
    try:
        done, pending = await asyncio.wait({t_out, t_in}, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        for task in done:
            if not task.cancelled():
                task.exception()
    finally:
        try:
            loop.remove_reader(master_fd)
        except Exception:
            pass
        try:
            os.close(master_fd)
        except OSError:
            pass
        # Detach the tmux client cleanly and destroy ONLY the ephemeral grouped view session.
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if cleanup_argv:
            subprocess.run(cleanup_argv, capture_output=True, check=False)
