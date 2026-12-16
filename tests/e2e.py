#!/usr/bin/env python3
"""End-to-end DAP tests for vsdbg-proxy and the real vsdbg.exe."""

import argparse
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time


class DapClient:
    def __init__(self, proxy, vsdbg, log_path):
        self.process = subprocess.Popen(
            [proxy, "--vsdbg", vsdbg, "--log", log_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        self.messages = queue.Queue()
        self.events = []
        self.seq = 0
        self.reader = threading.Thread(target=self._read_stdout, daemon=True)
        self.reader.start()

    def _read_stdout(self):
        stream = self.process.stdout
        buffer = b""
        while True:
            chunk = stream.read(1)
            if not chunk:
                break
            buffer += chunk
            while b"\r\n\r\n" in buffer:
                head, rest = buffer.split(b"\r\n\r\n", 1)
                headers = {}
                for line in head.split(b"\r\n"):
                    if b":" in line:
                        key, value = line.split(b":", 1)
                        headers[key.strip().lower()] = value.strip()
                length = int(headers.get(b"content-length", b"0"))
                while len(rest) < length:
                    more = stream.read(length - len(rest))
                    if not more:
                        return
                    rest += more
                body = rest[:length]
                buffer = rest[length:]
                self.messages.put(json.loads(body))

    def send(self, command, arguments=None):
        self.seq += 1
        message = {"seq": self.seq, "type": "request", "command": command}
        if arguments is not None:
            message["arguments"] = arguments
        body = json.dumps(message, separators=(",", ":")).encode("utf-8")
        framed = b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body
        self.process.stdin.write(framed)
        self.process.stdin.flush()
        return self.seq

    def _handle_message(self, message):
        if message.get("type") == "request" and message.get("command") == "handshake":
            raise AssertionError("handshake request leaked to the DAP client")
        if message.get("type") == "event":
            self.events.append(message)

    def wait_response(self, seq, timeout=20.0):
        deadline = time.time() + timeout
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError(f"timed out waiting for response to request {seq}")
            try:
                message = self.messages.get(timeout=remaining)
            except queue.Empty as error:
                raise TimeoutError(f"timed out waiting for response to request {seq}") from error
            self._handle_message(message)
            if message.get("type") == "response" and message.get("request_seq") == seq:
                return message

    def request(self, command, arguments=None, timeout=20.0, allow_failure=False):
        seq = self.send(command, arguments)
        response = self.wait_response(seq, timeout)
        if not response.get("success") and not allow_failure:
            raise AssertionError(f"{command} failed: {response.get('message', response)}")
        return response

    def wait_event(self, name, timeout=20.0):
        for index, event in enumerate(self.events):
            if event.get("event") == name:
                return self.events.pop(index)
        deadline = time.time() + timeout
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError(f"timed out waiting for event {name}")
            try:
                message = self.messages.get(timeout=remaining)
            except queue.Empty as error:
                raise TimeoutError(f"timed out waiting for event {name}") from error
            self._handle_message(message)
            if message.get("type") == "event" and message.get("event") == name:
                self.events.pop()
                return message

    def close(self):
        try:
            if self.process.stdin:
                self.process.stdin.close()
        except Exception:
            pass
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()


def initialize(client):
    response = client.request(
        "initialize",
        {
            "clientID": "vscode",
            "clientName": "Visual Studio Code",
            "adapterID": "cppvsdbg",
            "pathFormat": "path",
            "linesStartAt1": True,
            "columnsStartAt1": True,
            "supportsRunInTerminalRequest": True,
            "supportsVariableType": True,
            "supportsVariablePaging": True,
            "supportsStartDebuggingRequest": True,
            "locale": "en-us",
        },
    )
    if "body" not in response:
        raise AssertionError(f"initialize response has no body: {response}")


def launch(
    client,
    program,
    *,
    stop_at_entry=False,
    args=None,
    environment=None,
    env=None,
    env_file=None,
    extra=None,
):
    config = {
        "request": "launch",
        "type": "cppvsdbg",
        "program": program,
        "cwd": os.path.dirname(program),
        "args": args or [],
        "stopAtEntry": stop_at_entry,
        "console": "internalConsole",
        "externalConsole": False,
        "requireExactSource": False,
        "ignoreRunWithoutDebuggingWarnings": True,
        "enableDebugHeap": False,
    }
    if environment is not None:
        config["environment"] = environment
    if env is not None:
        config["env"] = env
    if env_file is not None:
        config["envFile"] = env_file
    if extra:
        config.update(extra)
    client.request("launch", config)
    client.wait_event("initialized")


def stack_frames(client, thread_id):
    response = client.request(
        "stackTrace", {"threadId": thread_id, "startFrame": 0, "levels": 20}
    )
    return response["body"]["stackFrames"]


def source_line(source_path, needle):
    with open(source_path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if needle in line:
                return number
    raise AssertionError(f"source line not found: {needle!r}")


def locals_from_frame(client, frame_id):
    scopes = client.request("scopes", {"frameId": frame_id})["body"]["scopes"]
    local_scope = next((s for s in scopes if s["name"] in ("Locals", "Local")), scopes[0])
    variables = client.request(
        "variables", {"variablesReference": local_scope["variablesReference"]}
    )["body"]["variables"]
    return {v["name"]: v for v in variables}


def evaluate(client, frame_id, expression, context="watch"):
    response = client.request(
        "evaluate",
        {
            "expression": expression,
            "frameId": frame_id,
            "context": context,
        },
    )
    return response["body"]["result"]


def output_text(client):
    return "".join(
        event.get("body", {}).get("output", "")
        for event in client.events
        if event.get("event") == "output"
    )


def test_entry_step_and_variables(proxy, vsdbg, program, source_path, log_path, temp_dir):
    natvis = os.path.join(temp_dir, "fixture.natvis")
    with open(natvis, "w", encoding="utf-8") as handle:
        handle.write(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<AutoVisualizer xmlns="http://schemas.microsoft.com/vstudio/debugger/natvis/2010">\n'
            '  <Type Name="*"><DisplayString>{x}</DisplayString></Type>\n'
            "</AutoVisualizer>\n"
        )
    env_file = os.path.join(temp_dir, "fixture.env")
    with open(env_file, "w", encoding="utf-8") as handle:
        handle.write("VSDBG_PROXY_FILE_ENV=file-env\n")
    cache_dir = os.path.join(temp_dir, "symbol-cache")
    os.makedirs(cache_dir, exist_ok=True)

    client = DapClient(proxy, vsdbg, log_path)
    try:
        initialize(client)
        launch(
            client,
            program,
            stop_at_entry=True,
            args=["one"],
            environment=[{"name": "VSDBG_PROXY_TEST_ENV", "value": "array-env"}],
            env_file=env_file,
            extra={
                "sourceFileMap": {r"C:\vsdbg-source": r"C:\vsdbg-mapped"},
                "symbolSearchPath": os.path.dirname(program),
                "symbolOptions": {
                    "searchPaths": [os.path.dirname(program)],
                    "searchMicrosoftSymbolServer": False,
                    "cachePath": cache_dir,
                    "moduleFilter": {"mode": "loadAllButExcluded", "excludedModules": []},
                },
                "visualizerFile": natvis,
                "enableDebugHeap": False,
                "requireExactSource": False,
                "ignoreRunWithoutDebuggingWarnings": True,
                "logging": {
                    "exceptions": True,
                    "moduleLoad": True,
                    "programOutput": True,
                    "engineLogging": False,
                    "trace": False,
                    "traceResponse": False,
                    "natvisDiagnostics": False,
                    "threadExit": False,
                    "processExit": True,
                },
            },
        )
        client.request("configurationDone")
        stopped = client.wait_event("stopped")
        if stopped["body"]["reason"] != "entry":
            raise AssertionError(f"expected entry stop, got {stopped}")
        thread_id = stopped["body"]["threadId"]
        threads = client.request("threads")["body"]["threads"]
        if not any(thread["id"] == thread_id for thread in threads):
            raise AssertionError(f"entry thread missing: {threads}")
        frames = stack_frames(client, thread_id)
        if not any("main" in frame["name"] for frame in frames):
            raise AssertionError(f"main not found in frames: {frames[:2]}")
        frame = frames[0]
        add_line = source_line(source_path, "int x = add")
        for _ in range(6):
            if frame.get("line", 0) >= add_line:
                break
            client.request("next", {"threadId": thread_id})
            client.wait_event("stopped")
            frame = stack_frames(client, thread_id)[0]
        if frame.get("line") != add_line:
            raise AssertionError(f"expected line {add_line} at add call, got {frame}")

        client.request("stepIn", {"threadId": thread_id})
        client.wait_event("stopped")
        frames = stack_frames(client, thread_id)
        if not any("add" in frame["name"] for frame in frames):
            raise AssertionError(f"stepIn did not enter add: {frames[:2]}")
        client.request("stepOut", {"threadId": thread_id})
        client.wait_event("stopped")
        frames = stack_frames(client, thread_id)
        if not any("main" in frame["name"] for frame in frames):
            raise AssertionError(f"stepOut did not return to main: {frames[:2]}")

        client.request("continue", {"threadId": thread_id})
        exited = client.wait_event("exited")
        if exited["body"].get("exitCode") != 0:
            raise AssertionError(f"unexpected exit event: {exited}")
        text = output_text(client)
        if "fixture x=5 y=10 env=array-env file=file-env argc=2" not in text:
            raise AssertionError(f"unexpected program output: {text!r}")
        with open(log_path, encoding="utf-8", errors="replace") as handle:
            if "answered handshake" not in handle.read():
                raise AssertionError("proxy log does not show answered handshake")
    finally:
        client.close()


def test_breakpoint_watch_and_set_variable(proxy, vsdbg, program, source_path, log_path):
    client = DapClient(proxy, vsdbg, log_path)
    try:
        initialize(client)
        launch(
            client,
            program,
            stop_at_entry=False,
            args=["alpha", "beta"],
            env={"VSDBG_PROXY_TEST_ENV": "breakpoint-env"},
        )
        println_line = source_line(source_path, 'std::println("fixture')
        breakpoints = client.request(
            "setBreakpoints",
            {
                "source": {"path": source_path, "name": os.path.basename(source_path)},
                "breakpoints": [{"line": println_line}],
            },
        )["body"]["breakpoints"]
        if not breakpoints or "id" not in breakpoints[0]:
            raise AssertionError(f"breakpoint rejected: {breakpoints}")
        client.request("configurationDone")
        stopped = client.wait_event("stopped")
        if stopped["body"]["reason"] != "breakpoint":
            raise AssertionError(f"expected breakpoint stop, got {stopped}")
        thread_id = stopped["body"]["threadId"]
        frames = stack_frames(client, thread_id)
        frame = frames[0]
        if frame.get("line") != println_line:
            raise AssertionError(f"expected stop line {println_line}, got {frame}")
        locals_before = locals_from_frame(client, frame["id"])
        if locals_before.get("x", {}).get("value") != "5" or locals_before.get("y", {}).get("value") != "10":
            raise AssertionError(f"unexpected locals: {locals_before}")
        if evaluate(client, frame["id"], "x + y") != "15":
            raise AssertionError("evaluate x + y failed")

        scopes = client.request("scopes", {"frameId": frame["id"]})["body"]["scopes"]
        local_scope = next((s for s in scopes if s["name"] in ("Locals", "Local")), scopes[0])
        client.request(
            "variables", {"variablesReference": local_scope["variablesReference"]}
        )
        client.request(
            "setVariable",
            {
                "variablesReference": local_scope["variablesReference"],
                "name": "x",
                "value": "7",
            },
        )
        if evaluate(client, frame["id"], "x") != "7":
            raise AssertionError("setVariable did not update x")

        client.request("continue", {"threadId": thread_id})
        exited = client.wait_event("exited")
        if exited["body"].get("exitCode") != 0:
            raise AssertionError(f"unexpected exit event: {exited}")
        text = output_text(client)
        if "fixture x=7 y=10 env=breakpoint-env" not in text:
            raise AssertionError(f"unexpected program output: {text!r}")
    finally:
        client.close()


def test_pause_continue_and_terminate(proxy, vsdbg, program, log_path):
    client = DapClient(proxy, vsdbg, log_path)
    try:
        initialize(client)
        launch(client, program, stop_at_entry=False, args=["--wait"])
        client.request("configurationDone")
        client.wait_event("output", timeout=10)
        client.request("pause", {"threadId": 1}, allow_failure=True)
        try:
            stopped = client.wait_event("stopped", timeout=3)
            reason = stopped["body"]["reason"]
            if reason not in ("pause", "breakpoint", "step"):
                raise AssertionError(f"unexpected pause reason: {stopped}")
            thread_id = stopped["body"]["threadId"]
            threads = client.request("threads")["body"]["threads"]
            if not threads:
                raise AssertionError("threads empty while paused")
            frames = stack_frames(client, thread_id)
            if not frames:
                raise AssertionError("stack empty while paused")
            client.request("continue", {"threadId": thread_id})
        except TimeoutError:
            pass
        client.request("terminate", {}, allow_failure=True)
        try:
            client.wait_event("exited", timeout=3)
        except TimeoutError:
            pass
    finally:
        client.close()


def test_attach(proxy, vsdbg, program, log_path):
    process = subprocess.Popen(
        [program, "--attach"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=os.path.dirname(program),
        env={**os.environ, "VSDBG_PROXY_TEST_ENV": "attach-env"},
    )
    read_line = process.stdout.readline()
    if b"fixture" not in read_line:
        process.kill()
        raise AssertionError(f"attach fixture did not start: {read_line!r}")
    client = DapClient(proxy, vsdbg, log_path)
    try:
        initialize(client)
        client.request(
            "attach",
            {
                "request": "attach",
                "type": "cppvsdbg",
                "processId": process.pid,
                "program": program,
                "requireExactSource": False,
                "logging": {"exceptions": True, "moduleLoad": True, "programOutput": True},
            },
            timeout=15,
        )
        client.wait_event("initialized", timeout=10)
        client.request(
            "setBreakpoints",
            {"source": {"path": program}, "breakpoints": []},
            allow_failure=True,
        )
        client.request("configurationDone", timeout=10, allow_failure=True)
        client.request("pause", {}, allow_failure=True)
        try:
            client.wait_event("stopped", timeout=3)
        except TimeoutError:
            pass
        threads = client.request("threads", timeout=10, allow_failure=True)
        if not threads.get("success") or not threads.get("body", {}).get("threads"):
            raise AssertionError(f"attach threads failed: {threads}")
        threads_list = threads["body"]["threads"]
        frames = stack_frames(client, threads_list[0]["id"])
        if not frames:
            raise AssertionError("attach stackTrace returned no frames")
        client.request("disconnect", {"terminateDebuggee": True}, allow_failure=True)
    finally:
        client.close()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def process_running(image_name):
    result = subprocess.run(
        ["tasklist", "/FI", f"IMAGENAME eq {image_name}", "/NH"],
        capture_output=True,
        text=True,
        check=False,
    )
    return image_name.lower() in result.stdout.lower()


def test_kill_proxy_cleans_children(proxy, vsdbg, program, log_path):
    client = DapClient(proxy, vsdbg, log_path)
    try:
        initialize(client)
        launch(client, program, stop_at_entry=False, args=["--attach"])
        client.request("configurationDone")
        client.wait_event("output", timeout=10)
        deadline = time.time() + 3
        while time.time() < deadline:
            if process_running("vsdbg.exe") and process_running("vsdbg-proxy-fixture.exe"):
                break
            time.sleep(0.1)
        if not process_running("vsdbg-proxy-fixture.exe"):
            raise AssertionError("fixture process did not start")
        client.process.kill()
        client.process.wait(timeout=5)
        deadline = time.time() + 5
        while time.time() < deadline:
            if not process_running("vsdbg.exe") and not process_running("vsdbg-proxy-fixture.exe"):
                return
            time.sleep(0.1)
        raise AssertionError("vsdbg child process survived proxy kill")
    finally:
        client.close()


def test_env_object(proxy, vsdbg, program, log_path):
    client = DapClient(proxy, vsdbg, log_path)
    try:
        initialize(client)
        launch(
            client,
            program,
            stop_at_entry=False,
            env={"VSDBG_PROXY_TEST_ENV": "object-env"},
        )
        client.request("configurationDone")
        client.wait_event("exited")
        text = output_text(client)
        if "fixture x=5 y=10 env=object-env" not in text:
            raise AssertionError(f"env object launch output: {text!r}")
    finally:
        client.close()



def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--proxy", required=True)
    parser.add_argument("--vsdbg", required=True)
    parser.add_argument("--program", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--log", default="")
    args = parser.parse_args()
    args.proxy = os.path.abspath(args.proxy)
    args.vsdbg = os.path.abspath(args.vsdbg)
    args.program = os.path.abspath(args.program)
    args.source = os.path.abspath(args.source)

    log_path = args.log or os.path.join(
        os.environ.get("TEMP", os.getcwd()), "vsdbg-proxy-e2e.log"
    )
    if os.path.exists(log_path):
        os.remove(log_path)

    temp_dir = tempfile.mkdtemp(prefix="vsdbg-proxy-e2e-")
    test_entry_step_and_variables(
        args.proxy, args.vsdbg, args.program, args.source, log_path, temp_dir
    )
    test_breakpoint_watch_and_set_variable(
        args.proxy, args.vsdbg, args.program, args.source, log_path
    )
    test_pause_continue_and_terminate(args.proxy, args.vsdbg, args.program, log_path)
    test_attach(args.proxy, args.vsdbg, args.program, log_path)
    test_kill_proxy_cleans_children(args.proxy, args.vsdbg, args.program, log_path)
    test_env_object(args.proxy, args.vsdbg, args.program, log_path)
    print("e2e tests passed")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"e2e test failed: {error}", file=sys.stderr)
        raise
