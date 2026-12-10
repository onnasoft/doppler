# Minimal Marionette client (stdlib only). Framing: "<len>:<json>".
import json, socket

class Marionette:
    def __init__(self, host="127.0.0.1", port=2828):
        self.s = socket.create_connection((host, port), timeout=120)
        self.id = 0
        self.greeting = self._recv()

    def _recv(self):
        head = b""
        while True:
            c = self.s.recv(1)
            if not c:
                raise RuntimeError("connection closed")
            if c == b":":
                break
            head += c
        n = int(head)
        data = b""
        while len(data) < n:
            chunk = self.s.recv(n - len(data))
            if not chunk:
                raise RuntimeError("connection closed mid-message")
            data += chunk
        return json.loads(data)

    def cmd(self, name, params=None):
        self.id += 1
        msg = json.dumps([0, self.id, name, params or {}]).encode()
        self.s.sendall(str(len(msg)).encode() + b":" + msg)
        while True:
            r = self._recv()
            if r[0] == 1 and r[1] == self.id:
                if r[2] is not None:
                    raise RuntimeError(f"{name}: {r[2]}")
                return r[3]

    def js(self, script, args=None):
        return self.cmd("WebDriver:ExecuteScript", {"script": script, "args": args or []}).get("value")
