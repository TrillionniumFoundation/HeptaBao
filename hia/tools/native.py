"""Compile HIA once and reuse its sealed image in an isolated test child.

This bridge contains no HeptaBao business logic. Python owns compilation,
transport, and the independent Core VM adapter; it is not a HIA server.
Native traps or deadlines stop the child and never retry a transition.
"""
from __future__ import annotations

import base64
import ctypes
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import tempfile
import threading
import time

try:
    from .toolchain import HEPTA_COMMIT, load_toolchain
except ImportError:  # Isolated child executes this exact file by pathname.
    from toolchain import HEPTA_COMMIT, load_toolchain

LOANS = frozenset({"readbuf", "mutbuf"})
MAX_EXTENT = 1024 * 1024
MAX_WIRE = 16 * 1024 * 1024
MAX_STDERR = 64 * 1024
PROTOCOL = "heptabao.hia.test-native.v1"


class NativeExecutionError(RuntimeError):
    """No successful result is available; this invocation is not retried."""

    def __init__(self, message, *, status="execution_failed", returncode=None):
        self.status, self.returncode = status, returncode
        super().__init__(message)


def _json(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _pack_arguments(signature, arguments, maximum_bytes):
    from hepta.hia_program import scalar_value_valid
    if type(arguments) not in (list, tuple) or len(arguments) != len(signature["params"]):
        raise ValueError("Arguments must match the exact HIA function arity")
    packed = []
    for typ, argument in zip(signature["params"], arguments):
        if typ in LOANS:
            if type(argument) not in (bytes, bytearray) or len(argument) > maximum_bytes:
                raise ValueError("HIA loans require bounded bytes or bytearray snapshots")
            packed.append({"base64": base64.b64encode(bytes(argument)).decode("ascii")})
        else:
            if not scalar_value_valid(argument, typ):
                raise ValueError(f"Argument does not fit the declared HIA {typ} type")
            packed.append(argument)
    return packed


def _unpack_arguments(signature, packed, maximum_bytes):
    if type(packed) is not list or len(packed) != len(signature["params"]):
        raise ValueError("Invalid argument count in native transport")
    result = []
    for typ, value in zip(signature["params"], packed):
        if typ in LOANS:
            if type(value) is not dict or set(value) != {"base64"}:
                raise ValueError("Invalid byte snapshot in native transport")
            data = base64.b64decode(value["base64"], validate=True)
            if len(data) > maximum_bytes:
                raise ValueError("Native transport byte extent exceeds its limit")
            result.append(data)
        else:
            result.append(value)
    _pack_arguments(signature, result, maximum_bytes)
    return result


def _load_sources(source_paths):
    from hepta.hia_agent_assembly import _parse_assembly_document
    from hepta.hia_program import verify_program
    from hepta.hia_program_tools import decode_json
    if isinstance(source_paths, (str, os.PathLike)):
        source_paths = [source_paths]
    if not isinstance(source_paths, (list, tuple)) or not source_paths:
        raise ValueError("One source path or a nonempty ordered path list is required")
    paths = [Path(path).resolve() for path in source_paths]
    if len(paths) != len(set(paths)):
        raise ValueError("A source may occur only once in a linked HIA module")
    documents, identities = [], []
    for path in paths:
        raw = path.read_bytes()
        if len(raw) > MAX_EXTENT:
            raise ValueError("HIA source exceeds the assembly input limit")
        documents.append(decode_json(raw) if raw.lstrip().startswith(b"{")
                         else _parse_assembly_document(raw))
        identities.append({"path": str(path), "sha256": sha256(raw).hexdigest(), "bytes": len(raw)})
    if len(documents) == 1:
        combined = documents[0]
    else:
        if any(document["schema"] != "hepta.hia.program.v8" for document in documents):
            raise ValueError("Linked HIA sources must all declare primitive Core v8")
        if any("exports" in document for document in documents):
            raise ValueError("Linked byte modules use bridge exports, not source scalar exports")
        combined = {"schema": "hepta.hia.program.v8", "module": "heptabao_linked",
                    "functions": [function for document in documents for function in document["functions"]]}
    # Syntax documents have no authority until the complete graph is checked.
    return verify_program(combined), identities


class NativeModule:
    """One compiled module and one persistent child with owned byte snapshots.

    call(name, args) returns result, post-call arguments, abi_status and status.
    Input bytearrays remain unchanged. exports restricts callable entry names;
    otherwise all supported entries are exposed for tests, not a production ABI.
    An ordered source-path list supports cross-file calls with one verification.
    """

    def __init__(self, source_paths, *, toolchain=None, exports=None,
                 maximum_bytes=MAX_EXTENT, timeout=5.0,
                 memory_bytes=512 * 1024 * 1024):
        if type(maximum_bytes) is not int or not 1 <= maximum_bytes <= MAX_EXTENT:
            raise ValueError("maximum_bytes must be in 1..1048576")
        if type(timeout) not in (float, int) or not math.isfinite(timeout) or not 0 < timeout <= 60:
            raise ValueError("Native timeout must be finite and in (0,60] seconds")
        if type(memory_bytes) is not int or not 64 * 1024 * 1024 <= memory_bytes <= 4 * 1024 * 1024 * 1024:
            raise ValueError("Native child address space must be 64 MiB..4 GiB")
        self.toolchain = load_toolchain(toolchain)
        self.program, self.sources = _load_sources(source_paths)
        self.maximum_bytes, self.timeout = maximum_bytes, float(timeout)
        self._lock, self._closed, self._process = threading.Lock(), False, None
        self._temporary = tempfile.TemporaryDirectory(prefix="heptabao-hia-native-")
        self._request_id = 0
        self._stdout, self._stderr = bytearray(), bytearray()
        try:
            from hepta.hia_native_byte_abi import PROFILE
            from hepta.hia_program_native import build_program_machine
            functions = {function["name"]: function for function in self.program.as_dict()["functions"]}
            if exports is None:
                selected = set(functions)
            else:
                if isinstance(exports, (str, bytes)):
                    raise ValueError("exports must be an iterable of function names")
                selected = set(exports)
                if not selected or selected - set(functions):
                    raise ValueError("exports names a missing HIA function or is empty")
            self.byte_exports = tuple(sorted(
                (name, maximum_bytes) for name, function in functions.items()
                if name in selected and function["returns"] == ["u32"]
                and any(param["type"] in LOANS for param in function["params"])))
            self.artifact = Path(self._temporary.name) / "module.so"
            started = time.monotonic_ns()
            self.receipt = build_program_machine(self.program, self.artifact, linker="ld",
                                                foreign_buffer_exports=self.byte_exports)
            self.build_ns = time.monotonic_ns() - started
            self.signatures = {}
            for name in self.receipt["exports"]:
                if name not in selected:
                    continue
                function = functions[name]
                signature = {"params": [param["type"] for param in function["params"]],
                             "returns": function["returns"]}
                if any(typ in LOANS for typ in signature["params"]):
                    signature.update(abi=PROFILE, max_buffer_bytes=maximum_bytes)
                self.signatures[name] = signature
            if exports is not None and selected != set(self.signatures):
                raise ValueError("A requested export has no supported native scalar/byte ABI")
            if not self.signatures:
                raise ValueError("HIA module has no supported native entrypoint")
            for source in self.sources:
                if sha256(Path(source["path"]).read_bytes()).hexdigest() != source["sha256"]:
                    raise ValueError("HIA source changed during compilation")
            manifest = {"schema": PROTOCOL, "artifact": str(self.artifact),
                        "artifact_sha256": self.receipt["artifact_sha256"],
                        "core_sha256": self.program.sha256, "signatures": self.signatures,
                        "maximum_bytes": maximum_bytes, "memory_bytes": memory_bytes}
            manifest_path = Path(self._temporary.name) / "manifest.json"
            manifest_path.write_bytes(_json(manifest))
            self._process = subprocess.Popen(
                [sys.executable, "-B", "-E", "-s", str(Path(__file__).resolve()),
                 "--worker", str(manifest_path), str(os.getpid()), str(self.toolchain)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True)
            for stream in (self._process.stdin, self._process.stdout, self._process.stderr):
                os.set_blocking(stream.fileno(), False)
            ready = self._exchange(None, self.timeout)
            if ready != {"schema": PROTOCOL, "ready": True, "core_sha256": self.program.sha256,
                         "artifact_sha256": self.receipt["artifact_sha256"]}:
                raise NativeExecutionError("Native child did not bind the compiled image")
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _exchange(self, payload, timeout):
        if self._process is None or self._closed:
            raise NativeExecutionError("Native module is closed")
        if payload is not None and len(payload) > MAX_WIRE:
            raise ValueError("Native request exceeds the transport byte budget")
        deadline, sent = time.monotonic() + timeout, 0
        wire = b"" if payload is None else payload + b"\n"
        with selectors.DefaultSelector() as selector:
            selector.register(self._process.stdout, selectors.EVENT_READ, "stdout")
            selector.register(self._process.stderr, selectors.EVENT_READ, "stderr")
            if wire:
                selector.register(self._process.stdin, selectors.EVENT_WRITE, "stdin")
            while True:
                if b"\n" in self._stdout:
                    line, _, remainder = self._stdout.partition(b"\n")
                    self._stdout = bytearray(remainder)
                    if sent != len(wire) or remainder or self._stderr:
                        raise NativeExecutionError("Unexpected native protocol output")
                    try:
                        return json.loads(line)
                    except (ValueError, UnicodeError) as error:
                        raise NativeExecutionError("Invalid JSON from the native child") from error
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._kill()
                    raise NativeExecutionError("Native invocation exceeded its wall deadline", status="budget_exceeded")
                if self._process.poll() is not None and not selector.get_map():
                    code = self._process.returncode
                    status = "trapped" if code in (-signal.SIGABRT, -signal.SIGILL) else "faulted"
                    detail = self._stderr.decode("utf-8", errors="replace")[-1000:]
                    raise NativeExecutionError(f"Native child exited without a result ({code}): {detail}",
                                               status=status, returncode=code)
                for key, _events in selector.select(min(remaining, 0.1)):
                    if key.data == "stdin":
                        try:
                            sent += os.write(key.fd, wire[sent:sent + 65536])
                        except BrokenPipeError:
                            selector.unregister(key.fileobj)
                            continue
                        if sent == len(wire):
                            selector.unregister(key.fileobj)
                    else:
                        chunk = os.read(key.fd, 65536)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        target = self._stdout if key.data == "stdout" else self._stderr
                        target.extend(chunk)
                        if len(target) > (MAX_WIRE if key.data == "stdout" else MAX_STDERR):
                            self._kill()
                            raise NativeExecutionError("Native output exceeded the transport byte budget")

    def _signature(self, function):
        if type(function) is not str or function not in self.signatures:
            raise ValueError("Unknown or unexported native HIA function")
        return self.signatures[function]

    def _prepare(self, function, arguments):
        return {"function": function,
                "arguments": _pack_arguments(self._signature(function), arguments, self.maximum_bytes)}

    def _decode_result(self, case, result):
        signature = self._signature(case["function"])
        if (type(result) is not dict or result.get("status") != "returned"
                or type(result.get("abi_status")) is not int):
            raise NativeExecutionError("Native child returned an incomplete observation")
        inputs = _unpack_arguments(signature, case["arguments"], self.maximum_bytes)
        outputs = _unpack_arguments(signature, result.get("arguments"), self.maximum_bytes)
        for typ, before, after in zip(signature["params"], inputs, outputs):
            if ((typ in LOANS and len(before) != len(after))
                    or (typ != "mutbuf" and before != after)):
                raise NativeExecutionError("Native call changed a read-only argument or buffer extent")
        from hepta.hia_program import scalar_value_valid
        value, returns = result.get("result"), signature["returns"]
        if returns and returns != ["unit"]:
            if not scalar_value_valid(value, returns[0]):
                raise NativeExecutionError("Native result has the wrong scalar type")
        elif value is not None:
            raise NativeExecutionError("Native void call returned a fabricated value")
        return {**result, "arguments": outputs}

    def call_many(self, cases, *, timeout=None):
        """Run an ordered batch; every case owns independent byte snapshots."""
        if type(cases) not in (list, tuple) or not 1 <= len(cases) <= 4096:
            raise ValueError("Native batches require 1..4096 cases")
        prepared = [self._prepare(case["function"], case["arguments"]) for case in cases]
        budget = self.timeout if timeout is None else timeout
        if type(budget) not in (int, float) or not math.isfinite(budget) or not 0 < budget <= 60:
            raise ValueError("Native batch timeout must be finite and in (0,60] seconds")
        with self._lock:
            request_id = self._request_id + 1
            payload = _json({"schema": PROTOCOL, "id": request_id, "cases": prepared})
            if len(payload) > MAX_WIRE:
                raise ValueError("Native batch exceeds the transport byte budget")
            try:
                response = self._exchange(payload, float(budget))
                if (type(response) is not dict or response.get("schema") != PROTOCOL
                        or response.get("id") != request_id
                        or type(response.get("results")) is not list
                        or len(response["results"]) != len(prepared)):
                    raise NativeExecutionError("Native batch response identity differs")
                self._request_id = request_id
                return [self._decode_result(case, result) for case, result in zip(prepared, response["results"])]
            except BaseException:
                self.close()
                raise

    def call(self, function, arguments, *, timeout=None):
        return self.call_many([{"function": function, "arguments": arguments}], timeout=timeout)[0]

    def reference(self, function, arguments, *, max_steps=1_000_000):
        """Independent pinned Core VM with separately owned external buffers."""
        signature = self._signature(function)
        snapshot = _unpack_arguments(signature, _pack_arguments(signature, arguments, self.maximum_bytes),
                                     self.maximum_bytes)
        from hepta.hia_program_runtime import execute_program
        if not any(typ in LOANS for typ in signature["params"]):
            observation = execute_program(self.program, function, snapshot, max_steps=max_steps)
            return {"status": observation["status"], "result": observation.get("result"),
                    "arguments": snapshot, "abi_status": 0, "observation": observation}
        from hepta.hia_program_runtime import _Machine, _Owner, _View
        machine = _Machine(self.program, max_steps, 16 * 1024 * 1024, None, 256)
        external, values = [], []
        for index, (typ, value) in enumerate(zip(signature["params"], snapshot)):
            if typ in LOANS:
                root = _Owner(-index - 1, bytearray(value))
                view = _View(root, typ == "mutbuf")
                external.append((index, typ, root, view))
                values.append(view)
            else:
                values.append(value)
        result = machine.invoke(machine.functions[function], values)
        if (machine.owners or machine.chains or machine.loans_started != machine.loans_ended
                or any(not root.active or not view.active for _, _, root, view in external)):
            raise NativeExecutionError("Reference invocation leaked or consumed a resource")
        observation = machine.report(function, "returned", result,
                                     external_roots=tuple(root for _, _, root, _ in external))
        outputs = list(snapshot)
        for index, typ, root, _view in external:
            outputs[index] = bytes(root.data)
            if typ == "readbuf" and outputs[index] != snapshot[index]:
                raise NativeExecutionError("Reference invocation modified a read-only buffer")
        return {"status": "returned", "result": result[0], "arguments": outputs,
                "abi_status": 0, "observation": observation}

    def _kill(self):
        if self._process is not None:
            try:
                os.killpg(self._process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self._process.wait(timeout=5)

    def close(self):
        if self._closed:
            return
        self._closed = True
        if self._process is not None:
            if self._process.stdin is not None:
                self._process.stdin.close()
            try:
                self._process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                self._kill()
            finally:
                for stream in (self._process.stdout, self._process.stderr):
                    if stream is not None:
                        stream.close()
        self._temporary.cleanup()


def _invoke(function, signature, packed, maximum_bytes):
    arguments = _unpack_arguments(signature, packed, maximum_bytes)
    native_args, buffers = [], []
    prefix, suffix = bytes([0xA5]) * 32, bytes([0x5A]) * 32
    for typ, argument in zip(signature["params"], arguments):
        if typ in LOANS:
            backing = ctypes.create_string_buffer(prefix + argument + suffix)
            native_args.extend((ctypes.addressof(backing) + len(prefix), len(argument)))
            buffers.append((typ, backing, argument))
        else:
            native_args.append(argument)
            buffers.append(None)
    value = function(*native_args)
    borrowed = any(typ in LOANS for typ in signature["params"])
    abi_status = value >> 32 if borrowed else 0
    value = value & 0xFFFFFFFF if borrowed else value
    if signature["returns"] == ["bool"]:
        value = bool(value)
    outputs = []
    for original, item in zip(arguments, buffers):
        if item is None:
            outputs.append(original)
            continue
        typ, backing, before = item
        raw = backing.raw
        after = raw[32:32 + len(before)]
        if raw[:32] != prefix or raw[32 + len(before):64 + len(before)] != suffix:
            raise ValueError("Native invocation changed buffer canaries")
        if typ == "readbuf" and after != before:
            raise ValueError("Native invocation changed a read-only argument")
        outputs.append(after)
    return {"status": "returned", "result": value, "abi_status": abi_status,
            "arguments": _pack_arguments(signature, outputs, maximum_bytes)}


def _worker(manifest_path, parent_pid, toolchain):
    load_toolchain(toolchain)
    from hepta.hia_agent_runner import _child_setup, _sealed_native_functions
    manifest_raw = Path(manifest_path).read_bytes()
    if len(manifest_raw) > MAX_WIRE:
        return 2
    manifest = json.loads(manifest_raw)
    if manifest["schema"] != PROTOCOL:
        return 2
    _child_setup(parent_pid, manifest["memory_bytes"], 3600)
    data = Path(manifest["artifact"]).read_bytes()
    if len(data) > 64 * 1024 * 1024 or sha256(data).hexdigest() != manifest["artifact_sha256"]:
        return 3
    with _sealed_native_functions(data, manifest["signatures"]) as functions:
        ready = {"schema": PROTOCOL, "ready": True, "core_sha256": manifest["core_sha256"],
                 "artifact_sha256": manifest["artifact_sha256"]}
        sys.stdout.buffer.write(_json(ready) + b"\n")
        sys.stdout.buffer.flush()
        previous = 0
        while True:
            raw = sys.stdin.buffer.readline(MAX_WIRE + 2)
            if not raw:
                return 0
            if len(raw) > MAX_WIRE + 1 or not raw.endswith(b"\n"):
                return 2
            request = json.loads(raw)
            if (request.get("schema") != PROTOCOL or type(request.get("id")) is not int
                    or request["id"] != previous + 1 or type(request.get("cases")) is not list
                    or not 1 <= len(request["cases"]) <= 4096):
                return 2
            results = []
            for case in request["cases"]:
                name = case["function"]
                results.append(_invoke(functions[name], manifest["signatures"][name], case["arguments"],
                                       manifest["maximum_bytes"]))
            previous = request["id"]
            response = _json({"schema": PROTOCOL, "id": previous, "results": results})
            if len(response) > MAX_WIRE:
                return 2
            sys.stdout.buffer.write(response + b"\n")
            sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 5 or sys.argv[1] != "--worker":
        raise SystemExit("Use NativeModule from tests; --worker is an internal transport.")
    raise SystemExit(_worker(sys.argv[2], int(sys.argv[3]), sys.argv[4]))
