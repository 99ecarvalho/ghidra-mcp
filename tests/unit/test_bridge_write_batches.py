"""Write capabilities are explicit, request-scoped, and never replayed."""

import asyncio
import inspect
import json
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from bridge_mcp_ghidra import dispatch, registry, state, static_tools, transport, write_context


class TestRequestCapabilities(unittest.TestCase):
    def test_two_thread_callers_do_not_share_tokens(self):
        barrier = threading.Barrier(2)
        fn = registry._build_tool_function("/rename_function", "POST", {"properties": {}})

        def send(*args, **kwargs):
            before = write_context.current_token()
            barrier.wait(timeout=5)
            self.assertEqual(write_context.current_token(), before)
            return before

        def caller(token):
            result = fn(write_token=token)
            self.assertIsNone(write_context.current_token())
            return result

        with patch.object(dispatch, "dispatch_post", side_effect=send), ThreadPoolExecutor(2) as pool:
            first = pool.submit(caller, "first-secret")
            second = pool.submit(caller, "second-secret")
            self.assertEqual(first.result(timeout=5), "first-secret")
            self.assertEqual(second.result(timeout=5), "second-secret")
        self.assertIsNone(write_context.current_token())

    def test_reset_after_dispatch_error_and_next_call(self):
        fn = registry._build_tool_function("/read", "GET", {"properties": {}})
        with patch.object(dispatch, "dispatch_get", side_effect=RuntimeError("failure")):
            with self.assertRaisesRegex(RuntimeError, "failure"):
                fn(write_token="secret")
        self.assertIsNone(write_context.current_token())
        with patch.object(dispatch, "dispatch_get", side_effect=lambda *a, **kw: write_context.current_token()):
            self.assertIsNone(fn())

    def test_nested_scope_restores_outer_capability(self):
        fn = registry._build_tool_function("/read", "GET", {"properties": {}})
        with write_context.use_token("outer"), patch.object(
            dispatch, "dispatch_get", side_effect=lambda *a, **kw: write_context.current_token()
        ):
            self.assertEqual(fn(write_token="inner"), "inner")
            self.assertEqual(write_context.current_token(), "outer")
            self.assertIsNone(fn())
            self.assertEqual(write_context.current_token(), "outer")

    def test_renew_and_end_preserve_required_body_token(self):
        schema = {
            "properties": {
                "write_token": {"type": "string", "source": "body"},
                "ttl_seconds": {"type": "integer", "source": "body", "default": 120},
            },
            "required": ["write_token"],
        }
        for endpoint in ("/renew_write_batch", "/end_write_batch"):
            with self.subTest(endpoint=endpoint):
                fn = registry._build_tool_function(endpoint, "POST", schema)
                signature = inspect.signature(fn)
                self.assertEqual(list(signature.parameters).count("write_token"), 1)
                self.assertIs(signature.parameters["write_token"].default, inspect.Parameter.empty)

                def send(path, data, query_params):
                    self.assertEqual(write_context.current_token(), "body-secret")
                    self.assertEqual(data, {"write_token": "body-secret", "ttl_seconds": 60})
                    self.assertIsNone(query_params)
                    return '{"success":true}'

                with patch.object(dispatch, "dispatch_post", side_effect=send):
                    fn(write_token="body-secret", ttl_seconds=60)
                self.assertIsNone(write_context.current_token())

    def test_begin_never_caches_the_returned_capability(self):
        begin = registry._build_tool_function("/begin_write_batch", "POST", {"properties": {}})
        mutate = registry._build_tool_function("/rename", "POST", {"properties": {}})
        tokens = []

        def send(endpoint, **kwargs):
            tokens.append((endpoint, write_context.current_token()))
            return '{"success":true,"write_token":"returned-secret"}'

        with patch.object(dispatch, "dispatch_post", side_effect=send):
            begin()
            mutate()
        self.assertEqual(tokens, [("/begin_write_batch", None), ("/rename", None)])

    def test_static_import_header_scope_ends_before_background_poll(self):
        ctx = SimpleNamespace(request_context=SimpleNamespace(session=object()))

        def send(endpoint, payload):
            self.assertEqual(write_context.current_token(), "import-secret")
            self.assertEqual(endpoint, "/import_file")
            self.assertNotIn("write_token", payload)
            return '{"data":{"analyzing":true,"name":"example"}}'

        def schedule(coro):
            try:
                self.assertIsNone(write_context.current_token())
            finally:
                coro.close()

        with patch.object(dispatch, "dispatch_post", side_effect=send), patch.object(
            static_tools.asyncio, "create_task", side_effect=schedule
        ) as create:
            asyncio.run(static_tools.import_file("/example", ctx=ctx, write_token="import-secret"))
        create.assert_called_once()
        self.assertIsNone(write_context.current_token())


class TestBackendCapability(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for module, attr, value in (
            (state, "_transport_mode", "tcp"),
            (state, "_active_tcp", "http://127.0.0.1:8089"),
            (state, "_active_socket", None),
            (state, "_connected_project", "example"),
            (transport, "_schema_target", None),
            (transport, "_write_batches_supported", False),
        ):
            self.stack.enter_context(patch.object(module, attr, value))

    def read_schema(self, tools):
        with patch.object(transport, "tcp_request", return_value=(json.dumps({"tools": tools}), 200)):
            transport.do_request("GET", "/mcp/schema")

    def test_unknown_capability_rejected_without_sending_secret(self):
        with write_context.use_token("secret"), patch.object(transport, "tcp_request") as send:
            body, status = transport.do_request("POST", "/rename")
        self.assertEqual(status, 423)
        self.assertEqual(json.loads(body)["code"], "write_batch_unsupported")
        self.assertNotIn("secret", body)
        send.assert_not_called()

    def test_gui_schema_rejected_without_sending_secret(self):
        self.read_schema([{"path": "/rename"}])
        with write_context.use_token("secret"), patch.object(transport, "tcp_request") as send:
            body, status = transport.do_request("POST", "/rename")
        self.assertEqual(status, 423)
        self.assertEqual(json.loads(body)["code"], "write_batch_unsupported")
        send.assert_not_called()

    def test_newly_selected_backend_cannot_reuse_old_capability_metadata(self):
        self.read_schema([{"path": "/begin_write_batch"}])
        state._active_tcp = "http://127.0.0.1:8090"
        with write_context.use_token("old-secret"), patch.object(transport, "tcp_request") as send:
            body, status = transport.do_request("POST", "/rename")
        self.assertEqual(status, 423)
        self.assertEqual(json.loads(body)["code"], "write_batch_unsupported")
        send.assert_not_called()

    def test_replacement_schema_removes_previous_support(self):
        self.read_schema([{"path": "/begin_write_batch"}])
        self.read_schema([{"path": "/rename"}])
        with write_context.use_token("secret"), patch.object(transport, "tcp_request") as send:
            _, status = transport.do_request("POST", "/rename")
        self.assertEqual(status, 423)
        send.assert_not_called()

    def test_reselecting_same_address_invalidates_previous_schema(self):
        self.read_schema([{"path": "/begin_write_batch"}])
        transport.select_backend("tcp", state._active_tcp)
        with write_context.use_token("old-secret"), patch.object(transport, "tcp_request") as send:
            _, status = transport.do_request("POST", "/rename")
        self.assertEqual(status, 423)
        send.assert_not_called()

    def test_capability_check_runs_under_transport_lock(self):
        observed = []

        class Lock:
            def __enter__(self):
                observed.append("locked")
                # Simulate another caller selecting a GUI before this caller
                # acquires the transport lock.
                transport._write_batches_supported = False

            def __exit__(self, *args):
                observed.append("unlocked")

        self.read_schema([{"path": "/begin_write_batch"}])
        with patch.object(state, "_ghidra_lock", Lock()), write_context.use_token("secret"), patch.object(
            transport, "tcp_request"
        ) as send:
            _, status = transport.do_request("POST", "/rename")
        self.assertEqual(status, 423)
        self.assertEqual(observed, ["locked", "unlocked"])
        send.assert_not_called()


class TestNoMutationReplay(unittest.TestCase):
    def test_post_never_reconnects_or_replays_uncertain_send(self):
        for token in (None, "secret"):
            for error in (ConnectionError("dropped"), OSError("dropped"), TimeoutError("timeout")):
                with self.subTest(token=token, error=type(error).__name__), patch.object(
                    dispatch, "_ensure_connected", return_value=None
                ), patch.object(transport, "do_request", side_effect=error) as send, patch.object(
                    dispatch, "_try_reconnect", return_value=True
                ) as reconnect, write_context.use_token(token):
                    result = dispatch.dispatch_post("/rename", {}, retries=3)
                self.assertIn("error", json.loads(result))
                send.assert_called_once()
                reconnect.assert_not_called()

    def test_token_bearing_legacy_get_never_replays(self):
        for outcome in (ConnectionError("dropped"), ("failure", 500)):
            with self.subTest(outcome=outcome), patch.object(
                dispatch, "_ensure_connected", return_value=None
            ), patch.object(transport, "do_request") as send, patch.object(
                dispatch, "_try_reconnect", return_value=True
            ) as reconnect, write_context.use_token("secret"):
                if isinstance(outcome, Exception):
                    send.side_effect = outcome
                else:
                    send.return_value = outcome
                result = dispatch.dispatch_get("/switch_program", retries=3)
            self.assertIn("error", json.loads(result))
            send.assert_called_once()
            reconnect.assert_not_called()

    def test_expired_token_error_is_preserved_without_refresh_or_reacquisition(self):
        denial = json.dumps({"success": False, "code": "write_batch_expired", "error": "Expired"})
        for method in ("GET", "POST"):
            with self.subTest(method=method), patch.object(
                dispatch, "_ensure_connected", return_value=None
            ), patch.object(transport, "do_request", return_value=(denial, 423)) as send, patch.object(
                dispatch, "_try_reconnect"
            ) as reconnect, write_context.use_token("old-secret"):
                result = dispatch.dispatch_get("/legacy_write") if method == "GET" else dispatch.dispatch_post("/rename", {})
            self.assertEqual(json.loads(result)["code"], "write_batch_expired")
            send.assert_called_once()
            self.assertNotIn("begin_write_batch", str(send.call_args))
            reconnect.assert_not_called()

    def test_disconnected_token_request_does_not_auto_refresh_schema(self):
        with patch.object(state, "_transport_mode", "none"), patch.object(
            state, "_connected_project", "example"
        ), patch.object(dispatch, "_try_reconnect") as reconnect, patch.object(
            transport, "do_request"
        ) as send, write_context.use_token("old-secret"):
            result = dispatch.dispatch_post("/rename", {})
        self.assertIn("error", json.loads(result))
        reconnect.assert_not_called()
        send.assert_not_called()

    def test_transport_exception_does_not_echo_token(self):
        with patch.object(dispatch, "_ensure_connected", return_value=None), patch.object(
            transport, "do_request", side_effect=ValueError("Invalid header: secret-capability")
        ), write_context.use_token("secret-capability"):
            result = dispatch.dispatch_post("/rename", {})
        self.assertNotIn("secret-capability", result)
        self.assertIn("[REDACTED]", result)
