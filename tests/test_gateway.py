import http.client
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import urlencode
from http.server import ThreadingHTTPServer

os.environ.setdefault("ORION_KEY_PEPPER", "test-pepper-that-is-long-enough-for-tests")
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import community_packs
import server


class GatewayHelpersTest(unittest.TestCase):
    def setUp(self):
        limiter = patch.object(server, "UPSTREAM_LIMITER", server.ProviderLimiter())
        limiter.start()
        self.addCleanup(limiter.stop)

    def test_password_hash_round_trip(self):
        encoded = server.password_hash("a long test password 123")
        self.assertTrue(server.verify_password("a long test password 123", encoded))
        self.assertFalse(server.verify_password("wrong password", encoded))
        self.assertNotIn("a long test password", encoded)

    def test_api_key_digest_is_keyed_and_stable(self):
        token = "sk-orion-test-secret-value"
        digest = server.token_digest(token)
        self.assertEqual(len(digest), 64)
        self.assertEqual(digest, server.token_digest(token))
        self.assertNotEqual(digest, token)

    def test_local_core_http_post_has_no_gateway_timeout(self):
        observed = {}

        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self, _limit):
                return b"{}"

        def fake_open(request, **kwargs):
            observed["request"] = request
            observed["kwargs"] = kwargs
            return Response()

        with patch.object(server, "open_no_redirect", side_effect=fake_open):
            result = server.post_json("http://127.0.0.1:8767/v1/chat/completions", {})

        self.assertEqual(result, ({}, None))
        self.assertEqual(observed["kwargs"], {"timeout": None})
        self.assertEqual(observed["request"].full_url, "http://127.0.0.1:8767/v1/chat/completions")

    def test_unbounded_private_http_opener_omits_timeout_argument(self):
        observed = {}

        class Opener:
            def open(self, request, **kwargs):
                observed["request"] = request
                observed["kwargs"] = kwargs
                return object()

        request = server.urllib.request.Request("http://127.0.0.1:8767/test")
        with patch.object(server.urllib.request, "build_opener", return_value=Opener()):
            response = server.open_no_redirect(request)

        self.assertIsNotNone(response)
        self.assertEqual(observed["request"], request)
        self.assertEqual(observed["kwargs"], {})

    def test_external_https_post_retains_35_second_timeout(self):
        observed = {}

        class Response:
            status = 200

            def read(self, _limit):
                return b"{}"

        class Connection:
            def __init__(self, _host, _ip, *, port=443, timeout):
                observed["timeout"] = timeout
                observed["port"] = port

            def request(self, *_args, **_kwargs):
                pass

            def getresponse(self):
                return Response()

            def close(self):
                pass

        with patch.object(server, "resolve_public_addresses", return_value=["203.0.113.8"]), patch.object(
            server, "PinnedHTTPSConnection", Connection
        ):
            result = server.post_json("https://provider.example/v1/chat/completions", {})

        self.assertEqual(result, ({}, None))
        self.assertEqual(observed["timeout"], 35)
        self.assertEqual(observed["port"], 443)

    def test_session_namespace_is_stable_but_tenant_scoped(self):
        a = server.namespaced_session(4, "client-session")
        self.assertEqual(a, server.namespaced_session(4, "client-session"))
        self.assertNotEqual(a, server.namespaced_session(5, "client-session"))
        self.assertTrue(a.startswith("tenant-4-"))

    def test_account_quota_defaults_are_high_daily_is_disabled_and_limits_are_configurable(self):
        self.assertEqual(server.RPM_LIMIT, 60_000)
        self.assertEqual(server.DAILY_LIMIT, 0)
        self.assertEqual(server.INPUT_TPM_LIMIT, 360_000_000)
        self.assertEqual(server.OUTPUT_TPM_LIMIT, 4_000_000)
        self.assertEqual(server.MAX_OUTPUT_TOKENS, 128_000)
        self.assertEqual(server.MAX_CONTEXT_TOKENS, 128_000)
        with patch.dict(os.environ, {
            "ORION_RPM_LIMIT": "75000",
            "ORION_DAILY_LIMIT": "0",
            "ORION_INPUT_TPM_LIMIT": "500000000",
            "ORION_OUTPUT_TPM_LIMIT": "8000000",
        }):
            self.assertEqual(server.configured_nonnegative_int("ORION_RPM_LIMIT", 30), 75_000)
            self.assertEqual(server.configured_nonnegative_int("ORION_DAILY_LIMIT", 1000), 0)
            self.assertEqual(server.configured_nonnegative_int("ORION_INPUT_TPM_LIMIT", 1), 500_000_000)
            self.assertEqual(server.configured_nonnegative_int("ORION_OUTPUT_TPM_LIMIT", 1), 8_000_000)
        for invalid in ("-1", "not-a-number"):
            with patch.dict(os.environ, {"ORION_RPM_LIMIT": invalid}), self.assertRaises(RuntimeError):
                server.configured_nonnegative_int("ORION_RPM_LIMIT", 60_000)

    def test_gateway_bind_defaults_to_loopback_and_accepts_only_specific_ip_literals(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(server.gateway_bind_target(), ("127.0.0.1", socket.AF_INET))
        with patch.dict(os.environ, {"ORION_GATEWAY_HOST": "203.0.113.42"}, clear=True):
            self.assertEqual(server.gateway_bind_target(), ("203.0.113.42", socket.AF_INET))
        with patch.dict(os.environ, {"ORION_GATEWAY_HOST": "2001:db8::42"}, clear=True):
            self.assertEqual(server.gateway_bind_target(), ("2001:db8::42", socket.AF_INET6))
        for invalid in ("", "api.example.com", "0.0.0.0", "::", "224.0.0.1"):
            with self.subTest(host=invalid), self.assertRaises(RuntimeError):
                server.gateway_bind_target(invalid)

    def test_core_delete_uses_account_namespaced_session_and_named_delete_route(self):
        response = {
            "object": "orion_synthexis.tool_result",
            "tool": "session_delete",
            "result": {"deleted": True},
        }
        with patch.object(server, "GGUF_URL", "http://127.0.0.1:8765"), patch.object(
            server, "CORE_TOKEN", "core-token"
        ), patch.object(server, "post_json", return_value=(response, None)) as post_json:
            self.assertEqual(server.delete_core_session(4, "client-session"), (True, ""))
        endpoint, payload = post_json.call_args.args
        self.assertEqual(endpoint, "http://127.0.0.1:8765/v1/orion-synthexis/session/delete")
        self.assertEqual(payload["model_id"], "orion-synthexis")
        self.assertEqual(payload["session_id"], server.namespaced_session(4, "client-session"))
        self.assertEqual(post_json.call_args.kwargs["bearer"], "core-token")

    def test_external_dns_rejects_mixed_public_and_private_answers(self):
        answers = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
        ]
        with patch.object(server.socket, "getaddrinfo", return_value=answers):
            self.assertEqual(server.resolve_public_addresses("mixed.example", 443), [])

    def test_pinned_https_connects_to_vetted_ip_with_original_tls_hostname(self):
        raw = type("RawSocket", (), {"close": lambda self: None})()
        seen = {}

        class FakeTLSContext:
            def wrap_socket(self, sock, *, server_hostname):
                seen["hostname"] = server_hostname
                return sock

        connection = server.PinnedHTTPSConnection("provider.example", "93.184.216.34")
        connection._context = FakeTLSContext()
        with patch.object(server.socket, "create_connection", return_value=raw) as create:
            connection.connect()
        self.addCleanup(connection.close)
        self.assertEqual(create.call_args.args[0], ("93.184.216.34", 443))
        self.assertEqual(seen["hostname"], "provider.example")

    def test_external_provider_registry_requires_https(self):
        with patch.dict(os.environ, {"ORION_BYOK_PROVIDERS": '[{"id":"bad","base_url":"http://example.com/v1","model":"m"}'}):
            with self.assertRaises(RuntimeError):
                server.parse_registry("ORION_BYOK_PROVIDERS", require_key=True)

    def test_only_reviewed_provider_ids_and_hosts_are_configurable(self):
        with patch.dict(os.environ, {
            "ORION_NOAUTH_PROVIDERS": '[{"id":"ai-horde","base_url":"https://oai.aihorde.net/v1","model":"model-a"}]',
        }):
            configured = server.parse_registry("ORION_NOAUTH_PROVIDERS", require_key=False)
        self.assertEqual(configured[0]["id"], "ai-horde")
        with patch.dict(os.environ, {
            "ORION_NOAUTH_PROVIDERS": '[{"id":"bridge-node","base_url":"https://example.org/v1","model":"m"}]',
        }), self.assertRaises(RuntimeError):
            server.parse_registry("ORION_NOAUTH_PROVIDERS", require_key=False)
        with patch.dict(os.environ, {
            "ORION_NOAUTH_PROVIDERS": '[{"id":"ai-horde","base_url":"https://example.org/v1","model":"m"}]',
        }), self.assertRaises(RuntimeError):
            server.parse_registry("ORION_NOAUTH_PROVIDERS", require_key=False)

    def test_required_upstream_client_identification(self):
        wikimedia = {
            "id": "wikimedia-liftwing",
            "base_url": "https://api.wikimedia.org/service/lw/inference/v1",
            "model": "llm-qwen3-14b",
        }
        with patch.dict(os.environ, {"ORION_WIKIMEDIA_CONTACT": "gateway-contact@example.org"}):
            bearer, headers, configured = server.provider_request_details(wikimedia)
        self.assertTrue(configured)
        self.assertEqual(bearer, "")
        self.assertIn("Orion-Synthexis-LinuxONE-API", headers["User-Agent"])
        self.assertIn("gateway-contact@example.org", headers["Api-User-Agent"])
        self.assertEqual(server.provider_url(wikimedia), "https://api.wikimedia.org/service/lw/inference/v1/models/llm-qwen3-14b/openai/v1/chat/completions")

        horde = {"id": "ai-horde", "base_url": "https://oai.aihorde.net/v1", "model": "model-a"}
        bearer, headers, configured = server.provider_request_details(horde)
        self.assertTrue(configured)
        self.assertEqual(bearer, "0000000000")
        self.assertEqual(headers["X-Title"], "Orion-Synthexis")

    def test_shared_provider_limiter_enforces_rate_and_concurrency(self):
        policy = dict(server.PROVIDER_POLICIES["ai-horde"])
        policy.update({"windows": ((60, 50),), "max_concurrency": 1})
        with patch.dict(server.PROVIDER_POLICIES, {"ai-horde": policy}):
            limiter = server.ProviderLimiter()
            first = limiter.acquire("ai-horde", "m")
            self.assertIsNotNone(first)
            self.assertIsNone(limiter.acquire("ai-horde", "m"))
            first.release()
            second = limiter.acquire("ai-horde", "m")
            self.assertIsNotNone(second)
            second.release()

        policy["windows"] = ((60, 1),)
        with patch.dict(server.PROVIDER_POLICIES, {"ai-horde": policy}):
            limiter = server.ProviderLimiter()
            first = limiter.acquire("ai-horde", "m")
            self.assertIsNotNone(first)
            first.release()
            self.assertIsNone(limiter.acquire("ai-horde", "m"))

    def test_builtin_noauth_routes_and_explicit_empty_override(self):
        with patch.dict(os.environ, {}, clear=True):
            configured = server.parse_registry("ORION_NOAUTH_PROVIDERS", require_key=False)
        self.assertEqual([item["id"] for item in configured], ["ai-horde", "wikimedia-liftwing"])
        self.assertEqual(configured[0]["base_url"], "https://oai.aihorde.net/v1")
        self.assertEqual(configured[0]["model"], "koboldcpp/Llama-3.2-3B-Instruct")
        self.assertEqual(configured[1]["base_url"], "https://api.wikimedia.org/service/lw/inference/v1")
        self.assertNotIn("key_env", server.PROVIDER_POLICIES["ai-horde"])
        self.assertNotIn("key_env", server.PROVIDER_POLICIES["wikimedia-liftwing"])
        with patch.dict(os.environ, {"ORION_NOAUTH_PROVIDERS": "[]"}):
            self.assertEqual(server.parse_registry("ORION_NOAUTH_PROVIDERS", require_key=False), [])

    def test_public_route_caps_match_reviewed_shared_quotas(self):
        self.assertEqual(server.PROVIDER_POLICIES["wikimedia-liftwing"]["windows"], ((3600, 100),))
        self.assertEqual(server.PROVIDER_POLICIES["wikimedia-liftwing"]["max_concurrency"], 1)
        self.assertEqual(server.PROVIDER_POLICIES["ai-horde"]["windows"], ((60, 90), (1, 2)))
        self.assertEqual(server.PROVIDER_POLICIES["ai-horde"]["max_concurrency"], 1)
        policy = dict(server.PROVIDER_POLICIES["ai-horde"])
        policy.update({"windows": ((60, 1),), "max_concurrency": 4})
        with patch.dict(server.PROVIDER_POLICIES, {"ai-horde": policy}):
            limiter = server.ProviderLimiter()
            first = limiter.acquire("ai-horde", "model-a")
            self.assertIsNotNone(first)
            self.assertIsNone(limiter.acquire("ai-horde", "model-b"))
            first.release()

    def test_ai_horde_adapter_observes_anonymous_free_limits_and_supported_fields(self):
        horde = {"id": "ai-horde", "model": "koboldcpp/Llama-3.2-3B-Instruct"}
        source = {
            "model": "orion-synthexis", "max_tokens": 512,
            "messages": [{"role": "user", "content": "hello"}],
            "session_id": "tenant-private", "context_limit": 4096,
            "parallel_tool_calls": False, "reasoning_effort": "low",
        }
        payload, outcome = server.provider_payload(horde, source, anonymous=True)
        self.assertIsNone(outcome)
        self.assertEqual(payload["model"], horde["model"])
        self.assertEqual(payload["max_tokens"], 512)
        self.assertTrue({"parallel_tool_calls", "reasoning_effort"}.issubset(payload))
        self.assertNotIn("session_id", payload)
        self.assertNotIn("context_limit", payload)

        for requested, expected in [
            ({"max_tokens": 15}, "unsupported_request"),
            ({"max_tokens": 513}, "anonymous_free_output_limit"),
            ({"n": 2}, "unsupported_request"),
            ({"frequency_penalty": 0.2}, "unsupported_request"),
            ({"tool_choice": "required"}, "unsupported_request"),
        ]:
            with self.subTest(requested=requested):
                _, outcome = server.provider_payload(horde, {**source, **requested}, anonymous=True)
                self.assertEqual(outcome, expected)

        byok_payload, byok_outcome = server.provider_payload(
            horde, {**source, "max_tokens": 1024}, anonymous=False
        )
        self.assertIsNone(byok_outcome)
        self.assertEqual(byok_payload["max_tokens"], 1024)

    def test_attribution_does_not_claim_local_expert_for_byok(self):
        answer = {"choices": [{"message": {"content": "ok"}}]}
        result = server.set_attribution(answer, "byok", routing_trace=[{"stage": "byok", "outcome": "answered"}])
        self.assertEqual(result["model"], "orion-synthexis")
        self.assertEqual(result["orion_synthexis"]["expert_wakes"], 0)
        self.assertEqual(result["orion_synthexis"]["provider_wakes"], 1)
        self.assertEqual(result["orion_synthexis"]["external_processing"], "third-party-ai-service")
        self.assertNotIn("provider", result["orion_synthexis"])
        self.assertNotIn("provider_id", result["orion_synthexis"])

    def test_required_upstream_attribution_is_the_only_public_provider_name(self):
        answer = {"choices": [{"message": {"content": "ok"}}]}
        result = server.set_attribution(answer, "no-auth-provider", required_attribution="Wikimedia Foundation")
        self.assertEqual(result["orion_synthexis"]["upstream_attribution"], "Wikimedia Foundation")

    def test_external_payload_filters_private_and_custom_fields(self):
        payload = server.external_payload({
            "messages": [{"role": "user", "content": "hello"}],
            "max_tokens": 1000,
            "session_id": "tenant-private",
            "context_limit": 4096,
            "pseudo_generation_memory": True,
            "role": "chat",
        }, "provider-model")
        self.assertEqual(payload["model"], "provider-model")
        self.assertEqual(payload["max_tokens"], 1000)
        self.assertNotIn("session_id", payload)
        self.assertNotIn("context_limit", payload)
        self.assertNotIn("pseudo_generation_memory", payload)
        self.assertNotIn("role", payload)

    def test_routing_runs_pseudo_then_byok_with_finite_cap(self):
        user = {"id": 7, "community_contributions_opt_in": 0, "chimera_memory_enabled": 1, "allow_noauth_providers": 0}
        calls = []
        pseudo_miss = {
            "choices": [{"message": {"content": "I don't have a verified Pseudo-AI answer for that yet."}}],
            "orion_synthexis": {"tier": "no-match"},
        }
        provider_answer = {"choices": [{"message": {"content": "BYOK answer"}}]}

        def fake_post(url, payload, *, bearer="", extra_headers=None):
            calls.append((url, payload, bearer, extra_headers))
            if len(calls) == 1:
                return pseudo_miss, None
            return provider_answer, None

        env = {
            "ORION_BYOK_PROVIDERS": '[{"id":"ai-horde","base_url":"https://oai.aihorde.net/v1","model":"test-model"}]',
            "ORION_NOAUTH_PROVIDERS": "[]",
        }
        with patch.dict(os.environ, env), patch.object(server, "MAX_OUTPUT_TOKENS", 1024), \
             patch.object(server, "post_json", side_effect=fake_post), patch.object(server, "external_url_is_public", return_value=True):
            status, result = server.choose_backend(
                {"model": "orion-synthexis", "session_id": "private-client-id", "max_tokens": 9000,
                 "context_limit": 99999, "messages": [{"role": "user", "content": "hello"}]},
                user,
                "ai-horde",
                "provider-secret",
            )

        self.assertEqual(status, 200)
        self.assertEqual(result["orion_synthexis"]["tier"], "byok")
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[0][0].endswith("/v1/chat/completions"))
        self.assertEqual(calls[0][1]["messages"][0]["role"], "user")
        provider_payload = calls[1][1]
        self.assertEqual(provider_payload["model"], "test-model")
        self.assertEqual(provider_payload["max_tokens"], 1024)
        self.assertNotIn("context_limit", provider_payload)
        self.assertNotIn("session_id", provider_payload)
        self.assertNotIn("pseudo_generation_memory", provider_payload)
        self.assertEqual(calls[1][2], "provider-secret")
        self.assertEqual(calls[1][3]["X-Title"], "Orion-Synthexis")
        self.assertNotIn("ai-horde", json.dumps(result))

    def test_anonymous_provider_requires_account_opt_in(self):
        user = {"id": 8, "community_contributions_opt_in": 0, "chimera_memory_enabled": 1, "allow_noauth_providers": 0}
        calls = []
        pseudo_miss = {
            "choices": [{"message": {"content": "No verified answer."}}],
            "orion_synthexis": {"tier": "no-match"},
        }
        gguf_answer = {"choices": [{"message": {"content": "Local answer"}}]}

        def fake_post(url, payload, *, bearer="", extra_headers=None):
            calls.append(url)
            return (pseudo_miss if "8766" in url else gguf_answer), None

        env = {
            "ORION_BYOK_PROVIDERS": "[]",
            "ORION_NOAUTH_PROVIDERS": '[{"id":"ai-horde","base_url":"https://oai.aihorde.net/v1","model":"m"}]',
        }
        with patch.dict(os.environ, env), patch.object(server, "post_json", side_effect=fake_post), patch.object(server, "external_url_is_public", return_value=True):
            status, result = server.choose_backend(
                {"messages": [{"role": "user", "content": "hello"}]}, user, "", ""
            )
        self.assertEqual(status, 200)
        self.assertEqual(result["orion_synthexis"]["tier"], "gguf")
        self.assertEqual(len(calls), 2)
        self.assertTrue(any("8767" in url for url in calls))
        self.assertFalse(any("oai.aihorde.net" in url for url in calls))

    def test_token_and_context_limits_reject_non_integer_inputs(self):
        base = {"messages": [{"role": "user", "content": "hello"}]}
        invalid = [
            {"max_tokens": True},
            {"max_tokens": 1.5},
            {"max_tokens": "512"},
            {"max_tokens": 0},
            {"context_limit": True},
            {"context_limit": "4096"},
            {"context_limit": 128},
            {"session_id": 123},
        ]
        user = {"id": 12, "community_contributions_opt_in": 0, "chimera_memory_enabled": 1, "allow_noauth_providers": 0}
        for extra in invalid:
            with self.subTest(extra=extra), patch.object(server, "post_json") as post:
                status, _ = server.choose_backend({**base, **extra}, user, "", "")
                self.assertEqual(status, 400)
                post.assert_not_called()

    def test_benign_ns_f_wording_is_not_locally_blocked(self):
        calls = []
        pseudo_answer = {
            "choices": [{"message": {"content": "NSFW is a workplace content-labeling acronym."}}],
            "orion_synthexis": {"tier": "pseudo-ai"},
        }

        def fake_post(url, payload, *, bearer="", extra_headers=None):
            calls.append((url, payload))
            return pseudo_answer, None

        with patch.dict(os.environ, {"ORION_BYOK_PROVIDERS": "[]", "ORION_NOAUTH_PROVIDERS": "[]"}), \
             patch.object(server, "post_json", side_effect=fake_post):
            status, result = server.choose_backend(
                {"messages": [{"role": "user", "content": "Explain the acronym NSFW in a workplace content-labeling policy; keep it non-explicit."}]},
                {"id": 18, "allow_noauth_providers": 0}, "", "",
            )

        self.assertEqual(status, 200)
        self.assertIn("NSFW", result["choices"][0]["message"]["content"])
        self.assertEqual(result["orion_synthexis"]["tier"], "pseudo-ai")
        self.assertEqual(len(calls), 1)

    def test_gguf_state_is_tenant_scoped_and_both_opt_out_paths_disable_updates(self):
        calls = []
        pseudo_miss = {
            "choices": [{"message": {"content": "No verified answer."}}],
            "orion_synthexis": {"tier": "no-match"},
        }
        gguf_answer = {"choices": [{"message": {"content": "GGUF fallback"}}]}

        def fake_post(url, payload, *, bearer="", extra_headers=None):
            calls.append((url, payload))
            return (pseudo_miss if "8766" in url else gguf_answer), None

        users = [
            {"id": 21, "community_contributions_opt_in": 1, "on_host_learning_enabled": 1, "chimera_memory_enabled": 1, "allow_noauth_providers": 0},
            {"id": 22, "community_contributions_opt_in": 0, "on_host_learning_enabled": 0, "chimera_memory_enabled": 0, "allow_noauth_providers": 0},
            {"id": 21, "community_contributions_opt_in": 1, "on_host_learning_enabled": 1, "chimera_memory_enabled": 1, "allow_noauth_providers": 0},
        ]
        request_options = [{}, {}, {"session_state": False}]
        env = {"ORION_BYOK_PROVIDERS": "[]", "ORION_NOAUTH_PROVIDERS": "[]"}
        with patch.dict(os.environ, env), patch.object(server, "post_json", side_effect=fake_post), \
             patch.object(server, "GGUF_URL", "http://127.0.0.1:8767"):
            for user, options in zip(users, request_options):
                status, result = server.choose_backend(
                    {"session_id": "same-client-session", "messages": [{"role": "user", "content": "hello"}], **options},
                    user,
                    "",
                    "",
                )
                self.assertEqual(status, 200)
                self.assertEqual(result["orion_synthexis"]["tier"], "gguf")

        pseudo_calls = [payload for url, payload in calls if "8766" in url]
        gguf_calls = [payload for url, payload in calls if "8767" in url]
        self.assertEqual(len(pseudo_calls), 3)
        self.assertTrue(all("session_id" not in payload for payload in pseudo_calls))
        self.assertTrue(all(payload["session_state"] is False for payload in pseudo_calls))
        self.assertTrue(all(payload["pseudo_generation_memory"] is False for payload in pseudo_calls))
        self.assertTrue(all(payload["post_answer_training"] is False for payload in pseudo_calls))
        self.assertEqual(len(gguf_calls), 3)
        self.assertNotEqual(gguf_calls[0]["session_id"], gguf_calls[1]["session_id"])
        self.assertEqual(gguf_calls[0]["session_id"], gguf_calls[2]["session_id"])
        self.assertEqual([payload["session_state"] for payload in gguf_calls], [True, False, False])
        self.assertEqual([payload["pseudo_generation_memory"] for payload in gguf_calls], [True, False, True])
        self.assertEqual([payload["post_answer_training"] for payload in gguf_calls], [True, False, True])

    def test_gguf_metadata_only_reports_note_conditioned_shared_learning(self):
        pseudo_miss = {"choices": [{"message": {"content": "No verified answer."}}], "orion_synthexis": {"tier": "no-match"}}
        gguf_answer = {"choices": [{"message": {"content": "local answer"}}]}
        cases = [
            ({"on_host_learning_enabled": 1, "account_context_shared_learning_enabled": 1}, [], False),
            ({"on_host_learning_enabled": 1, "account_context_shared_learning_enabled": 0}, [{"id": 1, "note": "preference"}], False),
            ({"on_host_learning_enabled": 1, "account_context_shared_learning_enabled": 1}, [{"id": 1, "note": "preference"}], True),
            ({"on_host_learning_enabled": 0, "account_context_shared_learning_enabled": 1}, [{"id": 1, "note": "preference"}], False),
        ]
        with patch.dict(os.environ, {"ORION_BYOK_PROVIDERS": "[]", "ORION_NOAUTH_PROVIDERS": "[]"}), \
             patch.object(server, "post_json", side_effect=[(pseudo_miss, None), (gguf_answer, None)] * len(cases)), \
             patch.object(server, "GGUF_URL", "http://127.0.0.1:8767"):
            for index, (preferences, notes, expected) in enumerate(cases):
                user = {"id": 80 + index, "allow_noauth_providers": 0, "chimera_memory_enabled": 0,
                        "account_memory_enabled": 1, **preferences}
                status, result = server.choose_backend(
                    {"messages": [{"role": "user", "content": "hello"}]}, user, "", "",
                    account_memory_notes=notes,
                )
                self.assertEqual(status, 200)
                memory_meta = result["orion_synthexis"]["account_memory"]
                self.assertEqual(memory_meta["shared_on_host_learning_enabled"], expected)

    def test_community_preference_does_not_upload_and_local_learning_is_independent(self):
        calls = []
        pseudo_miss = {
            "choices": [{"message": {"content": "No verified answer."}}],
            "orion_synthexis": {"tier": "no-match"},
        }
        gguf_answer = {"choices": [{"message": {"content": "local answer"}}]}

        def fake_post(url, payload, *, bearer="", extra_headers=None):
            calls.append((url, payload))
            return (pseudo_miss if "8766" in url else gguf_answer), None

        with patch.dict(os.environ, {"ORION_BYOK_PROVIDERS": "[]", "ORION_NOAUTH_PROVIDERS": "[]"}), \
             patch.object(server, "post_json", side_effect=fake_post), \
             patch.object(server, "GGUF_URL", "http://127.0.0.1:8767"):
            status, result = server.choose_backend(
                {"session_id": "client", "pseudo_generation_memory": True, "post_answer_training": True,
                 "messages": [{"role": "user", "content": "private prompt"}]},
                {"id": 40, "community_contributions_opt_in": 1, "on_host_learning_enabled": 1, "chimera_memory_enabled": 1, "allow_noauth_providers": 0},
                "",
                "",
            )
        self.assertEqual(status, 200)
        self.assertEqual(result["orion_synthexis"]["tier"], "gguf")
        self.assertEqual(["pseudo" if "8766" in url else "gguf" for url, _ in calls], ["pseudo", "gguf"])
        pseudo_payload = calls[0][1]
        gguf_payload = calls[1][1]
        self.assertFalse(pseudo_payload["pseudo_generation_memory"])
        self.assertFalse(pseudo_payload["post_answer_training"])
        self.assertTrue(gguf_payload["pseudo_generation_memory"])
        self.assertTrue(gguf_payload["post_answer_training"])
        self.assertFalse(any("https://" in url or "community" in url for url, _ in calls))

    def test_core_reset_route_uses_only_the_callers_tenant_namespace(self):
        with patch.object(server, "GGUF_URL", "http://127.0.0.1:8767"), \
             patch.object(server, "CORE_TOKEN", "private-core-token"), \
             patch.object(server, "post_json", return_value=({"tool": "session_reset", "result": {"reset": True}}, None)) as post:
            ok, error = server.reset_core_session(29, "shared-client-id")
        self.assertTrue(ok, error)
        args, kwargs = post.call_args
        self.assertEqual(args[0], "http://127.0.0.1:8767/v1/orion-synthexis/session/reset")
        self.assertEqual(args[1]["model_id"], "orion-synthexis")
        self.assertEqual(args[1]["session_id"], server.namespaced_session(29, "shared-client-id"))
        self.assertEqual(kwargs["bearer"], "private-core-token")

    def test_legacy_learning_value_does_not_override_new_preference_default(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy.sqlite3"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', community_learning INTEGER NOT NULL DEFAULT 1, allow_noauth_providers INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)")
                db.execute("INSERT INTO users(username,password_hash,role,community_learning,created_at) VALUES(?,?,?,?,?)", ("legacy", server.password_hash("legacy password 12345"), "user", 0, 1))
            with patch.object(server, "DB_PATH", path):
                server.init_db()
                with server.connect() as db:
                    row = db.execute("SELECT community_learning,community_contributions_opt_in,on_host_learning_enabled,chimera_memory_enabled FROM users WHERE username='legacy'").fetchone()
            self.assertEqual(row["community_learning"], 0)
            self.assertEqual(row["community_contributions_opt_in"], 1)
            self.assertEqual(row["on_host_learning_enabled"], 1)
            self.assertEqual(row["chimera_memory_enabled"], 1)

    def test_migration_preserves_existing_explicit_community_opt_out(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "saved-preferences.sqlite3"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', community_contributions_opt_in INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL)")
                db.execute("INSERT INTO users(username,password_hash,community_contributions_opt_in,created_at) VALUES(?,?,?,?)", ("opted-out", server.password_hash("legacy password 12345"), 0, 1))
            with patch.object(server, "DB_PATH", path):
                server.init_db()
                with server.connect() as db:
                    row = db.execute("SELECT community_contributions_opt_in,on_host_learning_enabled FROM users WHERE username='opted-out'").fetchone()
            self.assertEqual(row["community_contributions_opt_in"], 0)
            self.assertEqual(row["on_host_learning_enabled"], 1)

    def test_malformed_pseudo_metadata_is_ignored_before_gguf_fallback(self):
        calls = []
        malformed_pseudo = {
            "choices": [{"message": {"content": "untrusted malformed answer"}}],
            "orion_synthexis": {"tier": []},
        }
        gguf_answer = {"choices": [{"message": {"content": "fallback answer"}}]}

        def fake_post(url, payload, *, bearer="", extra_headers=None):
            calls.append(url)
            return (malformed_pseudo, None) if "8766" in url else (gguf_answer, None)

        with patch.dict(os.environ, {"ORION_BYOK_PROVIDERS": "[]", "ORION_NOAUTH_PROVIDERS": "[]"}), \
             patch.object(server, "post_json", side_effect=fake_post), \
             patch.object(server, "GGUF_URL", "http://127.0.0.1:8767"):
            status, result = server.choose_backend(
                {"messages": [{"role": "user", "content": "hello"}]},
                {"id": 13, "community_contributions_opt_in": 0, "chimera_memory_enabled": 1, "allow_noauth_providers": 0},
                "",
                "",
            )

        self.assertEqual(status, 200)
        self.assertEqual(result["choices"][0]["message"]["content"], "fallback answer")
        self.assertEqual(result["orion_synthexis"]["tier"], "gguf")
        trace = result["orion_synthexis"]["routing_trace"]
        self.assertEqual([step["stage"] for step in trace], ["pseudo-ai", "no-auth", "gguf"])
        self.assertEqual(trace[0]["outcome"], "invalid_metadata")
        self.assertEqual(trace[-1]["outcome"], "answered")
        self.assertEqual(len(calls), 2)

    def test_failed_provider_routes_fall_through_in_order_with_redacted_trace(self):
        pseudo_miss = {
            "choices": [{"message": {"content": "No verified answer."}}],
            "orion_synthexis": {"tier": "no-match"},
        }
        gguf_answer = {"choices": [{"message": {"content": "local fallback"}}]}
        calls = []

        def fake_post(url, payload, *, bearer="", extra_headers=None):
            calls.append((url, bearer, extra_headers))
            if "8766" in url:
                return pseudo_miss, None
            if bearer == "never-log-this-provider-secret":
                return None, "upstream returned HTTP 503"
            if bearer == "0000000000":
                return None, "upstream unavailable (TimeoutError)"
            return gguf_answer, None

        env = {
            "ORION_BYOK_PROVIDERS": '[{"id":"ai-horde","base_url":"https://oai.aihorde.net/v1","model":"m"}]',
            "ORION_NOAUTH_PROVIDERS": '[{"id":"ai-horde","base_url":"https://oai.aihorde.net/v1","model":"m"}]',
        }
        with patch.dict(os.environ, env), patch.object(server, "post_json", side_effect=fake_post), \
             patch.object(server, "external_url_is_public", return_value=True), \
             patch.object(server, "GGUF_URL", "http://127.0.0.1:8767"):
            status, result = server.choose_backend(
                {"messages": [{"role": "user", "content": "hello"}]},
                {"id": 14, "community_contributions_opt_in": 0, "chimera_memory_enabled": 1, "allow_noauth_providers": 1},
                "ai-horde",
                "never-log-this-provider-secret",
            )

        self.assertEqual(status, 200)
        self.assertEqual(["8766" if "8766" in url else "byok" if bearer == "never-log-this-provider-secret" else "anonymous" if bearer == "0000000000" else "gguf" for url, bearer, _ in calls],
                         ["8766", "byok", "anonymous", "gguf"])
        trace = result["orion_synthexis"]["routing_trace"]
        self.assertEqual([step["stage"] for step in trace], ["pseudo-ai", "byok", "no-auth", "gguf"])
        self.assertEqual([step["outcome"] for step in trace], ["declined", "upstream_error", "unavailable", "answered"])
        self.assertNotIn("never-log-this-provider-secret", json.dumps(result))
        self.assertNotIn("ai-horde", json.dumps(result))
        self.assertEqual(result["orion_synthexis"]["routing_explanation"], "The fixed GGUF fallback answered after earlier routes did not.")

    def test_upstream_rate_or_policy_rejection_stops_external_retries_but_allows_gguf(self):
        pseudo_miss = {
            "choices": [{"message": {"content": "No verified answer."}}],
            "orion_synthexis": {"tier": "no-match"},
        }
        gguf_answer = {"choices": [{"message": {"content": "local fallback"}}]}
        cases = [("byok", 429), ("noauth", 400), ("noauth", 403), ("noauth", 422)]
        for route, status_code in cases:
            with self.subTest(route=route, status=status_code):
                calls = []

                def fake_post(url, payload, *, bearer="", extra_headers=None):
                    calls.append((url, payload, bearer))
                    if "8766" in url:
                        return pseudo_miss, None
                    if "8767" in url:
                        return gguf_answer, None
                    return None, f"upstream returned HTTP {status_code}"

                byok = [{"id": "ai-horde", "base_url": "https://oai.aihorde.net/v1", "model": "byok-model"}]
                noauth = [
                    {"id": "ai-horde", "base_url": "https://oai.aihorde.net/v1", "model": "public-one"},
                    {"id": "wikimedia-liftwing", "base_url": "https://api.wikimedia.org/service/lw/inference/v1", "model": "llm-large"},
                ]
                env = {
                    "ORION_BYOK_PROVIDERS": json.dumps(byok),
                    "ORION_NOAUTH_PROVIDERS": json.dumps(noauth),
                }
                with patch.dict(os.environ, env), patch.object(server, "post_json", side_effect=fake_post), \
                     patch.object(server, "external_url_is_public", return_value=True), \
                     patch.object(server, "GGUF_URL", "http://127.0.0.1:8767"), \
                     patch.object(server, "UPSTREAM_LIMITER", server.ProviderLimiter()):
                    result_status, result = server.choose_backend(
                        {"messages": [{"role": "user", "content": "hello"}]},
                        {"id": 19, "allow_noauth_providers": 1},
                        "ai-horde" if route == "byok" else "",
                        "caller-secret" if route == "byok" else "",
                    )

                self.assertEqual(result_status, 200)
                self.assertEqual(result["orion_synthexis"]["tier"], "gguf")
                external_models = [payload.get("model") for url, payload, _ in calls if "https://" in url]
                if route == "byok":
                    self.assertEqual(external_models, ["byok-model"])
                    self.assertEqual(
                        [step["outcome"] for step in result["orion_synthexis"]["routing_trace"]],
                        ["declined", "rate_limited", "skipped_after_upstream_rejection", "answered"],
                    )
                else:
                    self.assertEqual(external_models, ["public-one"])
                    self.assertEqual(result["orion_synthexis"]["routing_trace"][1]["outcome"], "policy_rejected")
                self.assertTrue(any("8767" in url for url, _, _ in calls))
                self.assertNotIn("ai-horde", json.dumps(result))
                self.assertNotIn("caller-secret", json.dumps(result))
        for code in (400, 403, 422):
            self.assertEqual(server.route_outcome(None, f"upstream returned HTTP {code}"), "policy_rejected")

    def test_builtin_horde_route_is_opt_in_adapted_and_generically_disclosed(self):
        calls = []
        pseudo_miss = {
            "choices": [{"message": {"content": "No verified answer."}}],
            "orion_synthexis": {"tier": "no-match"},
        }
        horde_answer = {"choices": [{"message": {"content": "A public worker answer"}}]}

        def fake_post(url, payload, *, bearer="", extra_headers=None):
            calls.append((url, payload, bearer, extra_headers))
            if "8766" in url:
                return pseudo_miss, None
            if "8767" in url:
                return None, "upstream unavailable (ConnectionError)"
            return horde_answer, None

        user = {"id": 61, "allow_noauth_providers": 1}
        with patch.dict(os.environ, {}, clear=True), patch.object(server, "post_json", side_effect=fake_post), \
             patch.object(server, "external_url_is_public", return_value=True):
            status, result = server.choose_backend(
                {"messages": [{"role": "user", "content": "hello"}]}, user, "", ""
            )

        self.assertEqual(status, 200)
        self.assertEqual(result["choices"][0]["message"]["content"], "A public worker answer")
        self.assertEqual(result["model"], "orion-synthexis")
        self.assertEqual(result["orion_synthexis"]["tier"], "no-auth-provider")
        self.assertEqual(result["orion_synthexis"]["external_processing"], "third-party-ai-service")
        self.assertNotIn("ai-horde", json.dumps(result))
        self.assertEqual(len(calls), 2)
        url, payload, bearer, headers = calls[1]
        self.assertEqual(url, "https://oai.aihorde.net/v1/chat/completions")
        self.assertEqual(payload["model"], "koboldcpp/Llama-3.2-3B-Instruct")
        self.assertEqual(payload["max_tokens"], 512)
        self.assertEqual(bearer, "0000000000")
        self.assertEqual(headers["X-Title"], "Orion-Synthexis")

        calls.clear()
        with patch.dict(os.environ, {"ORION_NOAUTH_PROVIDERS": "[]"}), patch.object(server, "post_json", side_effect=fake_post):
            status, result = server.choose_backend(
                {"messages": [{"role": "user", "content": "hello"}]},
                {"id": 62, "allow_noauth_providers": 0}, "", "",
            )
        self.assertEqual(status, 503)
        self.assertEqual([call[0].split("://", 1)[-1].split("/", 1)[0] for call in calls], ["127.0.0.1:8766", "127.0.0.1:8767"])

    def test_builtin_wikimedia_route_is_failover_and_carries_required_attribution(self):
        calls = []
        pseudo_miss = {
            "choices": [{"message": {"content": "No verified answer."}}],
            "orion_synthexis": {"tier": "no-match"},
        }
        wikimedia_answer = {"choices": [{"message": {"content": "Wikimedia route answer"}}]}

        def fake_post(url, payload, *, bearer="", extra_headers=None):
            calls.append((url, payload, bearer, extra_headers))
            if "8766" in url:
                return pseudo_miss, None
            if "oai.aihorde.net" in url:
                return None, "upstream returned HTTP 503"
            return wikimedia_answer, None

        env = {"ORION_WIKIMEDIA_CONTACT": "operator@example.org"}
        with patch.dict(os.environ, env, clear=True), patch.object(server, "post_json", side_effect=fake_post), \
             patch.object(server, "external_url_is_public", return_value=True):
            status, result = server.choose_backend(
                {"messages": [{"role": "user", "content": "hello"}]},
                {"id": 63, "allow_noauth_providers": 1}, "", "",
            )

        self.assertEqual(status, 200)
        self.assertEqual(result["choices"][0]["message"]["content"], "Wikimedia route answer")
        self.assertEqual(result["orion_synthexis"]["tier"], "no-auth-provider")
        self.assertEqual(result["orion_synthexis"]["upstream_attribution"], "Wikimedia Foundation")
        self.assertNotIn("wikimedia-liftwing", json.dumps(result))
        self.assertEqual(len(calls), 3)
        url, payload, bearer, headers = calls[2]
        self.assertEqual(url, "https://api.wikimedia.org/service/lw/inference/v1/models/llm-qwen3-14b/openai/v1/chat/completions")
        self.assertEqual(payload["model"], "llm-qwen3-14b")
        self.assertEqual(bearer, "")
        self.assertEqual(headers["User-Agent"], headers["Api-User-Agent"])
        self.assertIn("operator@example.org", headers["Api-User-Agent"])
        self.assertEqual(result["orion_synthexis"]["routing_trace"][1]["outcome"], "upstream_error")


class GatewayHTTPTest(unittest.TestCase):
    """Exercise real dashboard and API routes over loopback using temporary state."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        env = patch.dict(os.environ, {
            "ORION_KEY_PEPPER": "http-test-pepper-that-is-long-enough-123",
            "ORION_CORE_TOKEN": "http-test-core-token-that-is-long-enough-123",
            "ORION_ADMIN_USER": "admin",
            "ORION_ADMIN_PASSWORD": "http test admin password 12345",
            "ORION_BYOK_PROVIDERS": "[]",
            "ORION_NOAUTH_PROVIDERS": "[]",
        })
        env.start()
        self.addCleanup(env.stop)
        db_path = patch.object(server, "DB_PATH", Path(self.temp.name) / "gateway.sqlite3")
        db_path.start()
        self.addCleanup(db_path.stop)
        server.LOGIN_COUNTS.clear()
        server.REGISTER_COUNTS.clear()
        server.UPSTREAM_LIMITER = server.ProviderLimiter()
        server.init_db()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_httpd)
        self.base = f"http://127.0.0.1:{self.httpd.server_port}"

    def _stop_httpd(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)

    def request(self, method, path, *, body=None, headers=None):
        raw = None
        request_headers = dict(headers or {})
        if isinstance(body, dict):
            raw = json.dumps(body).encode("utf-8")
            request_headers.setdefault("Content-Type", "application/json")
        elif body is not None:
            raw = body
        conn = http.client.HTTPConnection("127.0.0.1", self.httpd.server_port, timeout=5)
        try:
            conn.request(method, path, body=raw, headers=request_headers)
            response = conn.getresponse()
            payload = response.read()
            return response.status, payload, dict(response.getheaders())
        finally:
            conn.close()

    def dashboard_session(self, username="admin", password="http test admin password 12345"):
        status, _, headers = self.request(
            "POST", "/login",
            body=urlencode({"username": username, "password": password}).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status, 303)
        cookie_header = headers.get("Set-Cookie", "")
        cookie = cookie_header.split(";", 1)[0]
        self.assertTrue(cookie.startswith("orion_session="))
        status, page, _ = self.request("GET", "/dashboard", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        match = re.search(rb'<meta name="csrf" content="([^"]+)"', page)
        self.assertIsNotNone(match)
        return cookie, match.group(1).decode("ascii")

    def dashboard_post(self, cookie, csrf, path, body):
        return self.request(
            "POST", path, body=body,
            headers={"Cookie": cookie, "X-CSRF-Token": csrf},
        )

    def create_key(self, cookie, csrf, label):
        status, raw, _ = self.dashboard_post(cookie, csrf, "/dashboard/api/keys", {"label": label})
        self.assertEqual(status, 201, raw)
        return json.loads(raw)

    def register_user(self, username, password):
        status, raw, headers = self.request(
            "POST", "/register", body={"username": username, "password": password}
        )
        return status, json.loads(raw), headers

    def test_dashboard_status_is_authenticated_reports_uptime_and_hides_route_identity(self):
        unauthenticated, _, _ = self.request("GET", "/dashboard/api/status")
        self.assertEqual(unauthenticated, 401)
        cookie, _ = self.dashboard_session()
        env = {
            "ORION_BYOK_PROVIDERS": json.dumps([
                {"id": "pollinations", "base_url": "https://gen.pollinations.ai/v1", "model": "private-model"}
            ]),
            "ORION_NOAUTH_PROVIDERS": json.dumps([
                {"id": "wikimedia-liftwing", "base_url": "https://api.wikimedia.org/service/lw/inference/v1", "model": "llm-qwen3-14b"}
            ]),
            "ORION_POLLINATIONS_API_KEY": "status-test-secret",
        }
        with patch.dict(os.environ, env), \
             patch.object(server, "PSEUDO_URL", "http://127.0.0.1:8766"), \
             patch.object(server, "GGUF_URL", "http://127.0.0.1:8767"), \
             patch.object(server, "post_json", side_effect=AssertionError("status must not probe dependencies")):
            status, page, _ = self.request("GET", "/dashboard", headers={"Cookie": cookie})
            self.assertEqual(status, 200)
            self.assertIn(b"Gateway status", page)
            self.assertIn(b"gatewayProcessStatus", page)
            status, raw, _ = self.request("GET", "/dashboard/api/status", headers={"Cookie": cookie})
            self.assertEqual(status, 200, raw)
            first = json.loads(raw)
            self.assertEqual(first["gateway"]["state"], "running")
            self.assertGreaterEqual(first["gateway"]["uptime_seconds"], 0)
            self.assertTrue(first["dependencies"]["pseudo_core"]["configured"])
            self.assertEqual(first["dependencies"]["pseudo_core"]["availability"], "not_probed")
            self.assertTrue(first["dependencies"]["local_gguf"]["configured"])
            self.assertEqual(first["route_registry"], {"state": "valid", "configured_routes": 2})
            self.assertEqual(first["external_upstream_availability"], "not_probed")
            server.time.sleep(1.05)
            status, raw, _ = self.request("GET", "/dashboard/api/status", headers={"Cookie": cookie})
            self.assertEqual(status, 200, raw)
            second = json.loads(raw)
            self.assertGreater(second["gateway"]["uptime_seconds"], first["gateway"]["uptime_seconds"])
            serialized = json.dumps(second)
            for private_value in ("pollinations", "wikimedia-liftwing", "gen.pollinations.ai", "private-model", "status-test-secret"):
                self.assertNotIn(private_value, serialized)

    def test_free_self_registration_immediately_issues_key_and_allows_login(self):
        status, page, _ = self.request("GET", "/register")
        self.assertEqual(status, 200)
        self.assertIn(b"No payment", page)
        self.assertIn(b"Create account and API key", page)

        password = "self signup password 12345"
        status, result, headers = self.register_user("new-user", password)
        self.assertEqual(status, 201, result)
        self.assertTrue(result["account_created"])
        self.assertTrue(result["api_key"].startswith("sk-orion-"))
        self.assertIn("shown only once", result["message"])
        cookie = headers["Set-Cookie"].split(";", 1)[0]

        status, raw, _ = self.request("GET", "/dashboard/api/state", headers={"Cookie": cookie})
        self.assertEqual(status, 200, raw)
        state = json.loads(raw)
        self.assertEqual(state["username"], "new-user")
        self.assertEqual(state["role"], "user")
        self.assertEqual(len(state["keys"]), 1)
        self.assertEqual(state["keys"][0]["prefix"], result["api_key_prefix"])
        self.assertTrue(state["account_memory_enabled"])
        self.assertFalse(state["external_memory_processing_enabled"])

        status, raw, _ = self.request(
            "GET", "/v1/models", headers={"Authorization": "Bearer " + result["api_key"]}
        )
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw)["data"][0]["id"], "orion-synthexis")

        status, _, headers = self.request(
            "POST", "/login",
            body=urlencode({"username": "new-user", "password": password}).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status, 303)
        self.assertTrue(headers["Set-Cookie"].startswith("orion_session="))

        with server.connect() as db:
            columns = {row[1] for row in db.execute("PRAGMA table_info(users)")}
            stored = db.execute("SELECT token_hash FROM api_keys WHERE prefix=?", (result["api_key_prefix"],)).fetchone()
        self.assertFalse(any(word in name.lower() for name in columns for word in ("billing", "payment", "subscription", "plan")))
        self.assertNotEqual(stored["token_hash"], result["api_key"])
        for path in ("/billing", "/checkout", "/subscription"):
            status, _, _ = self.request("GET", path)
            self.assertEqual(status, 404, path)

    def test_self_registered_accounts_have_isolated_keys_notes_and_rate_limits(self):
        status, first, first_headers = self.register_user("account-one", "account one password 12345")
        self.assertEqual(status, 201, first)
        status, second, second_headers = self.register_user("account-two", "account two password 12345")
        self.assertEqual(status, 201, second)
        first_key = first["api_key"]
        second_key = second["api_key"]
        first_cookie = first_headers["Set-Cookie"].split(";", 1)[0]
        second_cookie = second_headers["Set-Cookie"].split(";", 1)[0]

        status, raw, _ = self.request(
            "POST", "/v1/orion-synthexis/memory/notes", body={"note": "first account only"},
            headers={"Authorization": "Bearer " + first_key},
        )
        self.assertEqual(status, 201, raw)
        note_id = json.loads(raw)["note"]["id"]
        status, raw, _ = self.request(
            "GET", "/v1/orion-synthexis/memory", headers={"Authorization": "Bearer " + second_key}
        )
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw)["notes"], [])
        status, raw, _ = self.request(
            "POST", "/v1/orion-synthexis/memory/notes/delete", body={"id": note_id},
            headers={"Authorization": "Bearer " + second_key},
        )
        self.assertEqual(status, 404, raw)

        status, page, _ = self.request("GET", "/dashboard", headers={"Cookie": second_cookie})
        self.assertEqual(status, 200)
        csrf = re.search(rb'<meta name="csrf" content="([^\"]+)', page).group(1).decode()
        with server.connect() as db:
            first_key_id = db.execute("SELECT id FROM api_keys WHERE prefix=?", (first["api_key_prefix"],)).fetchone()["id"]
        status, raw, _ = self.dashboard_post(second_cookie, csrf, "/dashboard/api/keys/revoke", {"id": first_key_id})
        self.assertEqual(status, 404, raw)
        status, raw, _ = self.request("GET", "/dashboard/api/state", headers={"Cookie": second_cookie})
        self.assertEqual(status, 200, raw)
        self.assertEqual([key["prefix"] for key in json.loads(raw)["keys"]], [second["api_key_prefix"]])
        self.assertNotIn("first account only", raw.decode())
        self.assertNotEqual(first_cookie, second_cookie)

    def test_registration_has_an_operational_ip_rate_limit(self):
        for index in range(10):
            status, _, _ = self.register_user("x", "too short")
            self.assertEqual(status, 400, index)
        status, result, _ = self.register_user("rate-limited", "long enough password 12345")
        self.assertEqual(status, 429, result)
        self.assertIn("rate limit", result["error"])

    def test_account_notes_crud_reset_delete_and_no_automatic_chat_capture(self):
        status, user, _ = self.register_user("memory-user", "memory user password 12345")
        self.assertEqual(status, 201, user)
        key = user["api_key"]
        auth = {"Authorization": "Bearer " + key}
        status, raw, _ = self.request("GET", "/v1/orion-synthexis/memory", headers=auth)
        self.assertEqual(status, 200, raw)
        self.assertTrue(json.loads(raw)["enabled"])
        self.assertEqual(json.loads(raw)["notes"], [])

        pseudo_answer = {"choices": [{"message": {"content": "A simple answer"}}], "orion_synthexis": {"tier": "pseudo-ai"}}
        with patch.object(server, "post_json", return_value=(pseudo_answer, None)):
            status, raw, _ = self.request(
                "POST", "/v1/chat/completions",
                body={"model": "orion-synthexis", "messages": [{"role": "user", "content": "do not save this raw chat"}]},
                headers=auth,
            )
        self.assertEqual(status, 200, raw)
        status, raw, _ = self.request("GET", "/v1/orion-synthexis/memory", headers=auth)
        self.assertEqual(json.loads(raw)["notes"], [])

        created = []
        for note_text in ("My preferred style is concise.", "I work in Rust."):
            status, raw, _ = self.request(
                "POST", "/v1/orion-synthexis/memory/notes", body={"note": note_text}, headers=auth
            )
            self.assertEqual(status, 201, raw)
            created.append(json.loads(raw)["note"])
        status, raw, _ = self.request("GET", "/v1/orion-synthexis/memory", headers=auth)
        self.assertEqual([item["note"] for item in json.loads(raw)["notes"]], [item["note"] for item in created])
        status, raw, _ = self.request(
            "POST", "/v1/orion-synthexis/memory/notes/delete", body={"id": created[0]["id"]}, headers=auth
        )
        self.assertEqual(status, 200, raw)
        self.assertTrue(json.loads(raw)["deleted"])

        status, raw, _ = self.request(
            "POST", "/v1/orion-synthexis/memory/settings",
            body={"enabled": True, "external_processing_opt_in": True, "shared_learning_opt_in": True},
            headers=auth,
        )
        self.assertEqual(status, 200, raw)
        settings = json.loads(raw)
        self.assertIn("third-party", settings["external_processing_disclosure"].lower())
        self.assertIn("affect other accounts", settings["shared_learning_disclosure"])

        status, raw, _ = self.request("POST", "/v1/orion-synthexis/memory/reset", body={}, headers=auth)
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw)["deleted_notes"], 1)
        status, raw, _ = self.request("GET", "/v1/orion-synthexis/memory", headers=auth)
        state = json.loads(raw)
        self.assertEqual(state["notes"], [])
        self.assertTrue(state["external_processing_opt_in"])
        self.assertTrue(state["shared_learning_opt_in"])

        status, raw, _ = self.request("POST", "/v1/orion-synthexis/memory/notes", body={"note": "remove me"}, headers=auth)
        self.assertEqual(status, 201, raw)
        status, raw, _ = self.request("POST", "/v1/orion-synthexis/memory/delete", body={}, headers=auth)
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw)["deleted_notes"], 1)
        status, raw, _ = self.request("GET", "/v1/orion-synthexis/memory", headers=auth)
        state = json.loads(raw)
        self.assertEqual(state["notes"], [])
        self.assertFalse(state["enabled"])
        self.assertFalse(state["external_processing_opt_in"])
        self.assertFalse(state["shared_learning_opt_in"])
        with server.connect() as db:
            remaining = db.execute(
                "SELECT COUNT(*) FROM account_memory_notes WHERE user_id=(SELECT user_id FROM api_keys WHERE prefix=?)",
                (user["api_key_prefix"],),
            ).fetchone()[0]
            consent = db.execute(
                "SELECT account_memory_enabled,external_memory_processing_enabled,account_context_shared_learning_enabled FROM users WHERE username='memory-user'"
            ).fetchone()
        self.assertEqual(remaining, 0)
        self.assertEqual(tuple(consent), (0, 0, 0))

    def test_saved_notes_survive_a_gateway_process_restart(self):
        status, user, _ = self.register_user("persist-user", "persist user password 12345")
        self.assertEqual(status, 201, user)
        status, raw, _ = self.request(
            "POST", "/v1/orion-synthexis/memory/notes", body={"note": "saved before restart"},
            headers={"Authorization": "Bearer " + user["api_key"]},
        )
        self.assertEqual(status, 201, raw)
        with server.connect() as db:
            user_id = db.execute("SELECT id FROM users WHERE username='persist-user'").fetchone()["id"]
        child_code = (
            "import json,server; server.init_db(); "
            "db_context=server.connect(); db=db_context.__enter__(); "
            f"print(json.dumps(server.account_memory.list_notes(db,{user_id}))); "
            "db_context.__exit__(None,None,None)"
        )
        child_env = os.environ.copy()
        child_env["ORION_DB_PATH"] = str(server.DB_PATH)
        child_env["ORION_KEY_PEPPER"] = "http-test-pepper-that-is-long-enough-123"
        child_env["ORION_CORE_TOKEN"] = "http-test-core-token-that-is-long-enough-123"
        child = subprocess.run(
            [sys.executable, "-c", child_code], cwd=str(Path(__file__).resolve().parents[1]),
            env=child_env, capture_output=True, text=True, check=True,
        )
        self.assertEqual(json.loads(child.stdout)[0]["note"], "saved before restart")

    def test_account_notes_are_not_sent_to_byok_or_noauth_without_explicit_opt_in(self):
        notes = [{"id": 1, "note": "secret account preference"}]
        body = {"messages": [{"role": "user", "content": "hello"}]}
        pseudo_miss = {"choices": [{"message": {"content": "No verified answer."}}], "orion_synthexis": {"tier": "no-match"}}
        external_answer = {"choices": [{"message": {"content": "external answer"}}]}
        provider = {"id": "ai-horde", "base_url": "https://oai.aihorde.net/v1", "model": "public-model"}

        for route in ("byok", "noauth"):
            for opted_in in (False, True):
                calls = []

                def fake_post(url, payload, *, bearer="", extra_headers=None):
                    if "8766" in url:
                        calls.append(("pseudo", payload))
                        return pseudo_miss, None
                    calls.append(("external", payload))
                    return external_answer, None

                user = {
                    "id": 700, "user_id": 700, "account_memory_enabled": 1,
                    "external_memory_processing_enabled": int(opted_in),
                    "account_context_shared_learning_enabled": 0,
                    "on_host_learning_enabled": 0, "chimera_memory_enabled": 0,
                    "allow_noauth_providers": int(route == "noauth"),
                }
                env = {
                    "ORION_BYOK_PROVIDERS": json.dumps([provider] if route == "byok" else []),
                    "ORION_NOAUTH_PROVIDERS": json.dumps([provider] if route == "noauth" else []),
                }
                with patch.dict(os.environ, env), patch.object(server, "post_json", side_effect=fake_post), \
                     patch.object(server, "external_url_is_public", return_value=True), \
                     patch.object(server, "UPSTREAM_LIMITER", server.ProviderLimiter()):
                    status, result = server.choose_backend(
                        body, user, "ai-horde" if route == "byok" else "", "caller-key" if route == "byok" else "",
                        account_memory_notes=notes,
                    )
                self.assertEqual(status, 200)
                external_payload = next(payload for tier, payload in calls if tier == "external")
                if opted_in:
                    self.assertEqual(external_payload["messages"][0]["role"], "system")
                    self.assertIn("third-party AI service", external_payload["messages"][0]["content"])
                    self.assertIn("secret account preference", external_payload["messages"][0]["content"])
                    self.assertTrue(result["orion_synthexis"]["account_memory"]["sent_to_third_party"])
                    self.assertIn("third-party", result["orion_synthexis"]["external_processing_notice"])
                else:
                    self.assertEqual(external_payload["messages"], body["messages"])
                    self.assertFalse(result["orion_synthexis"]["account_memory"]["sent_to_third_party"])
                    self.assertNotIn("external_processing_notice", result["orion_synthexis"]["account_memory"])

    def test_http_key_create_revoke_and_per_account_quota(self):
        cookie, csrf = self.dashboard_session()
        first = self.create_key(cookie, csrf, "first")
        second = self.create_key(cookie, csrf, "second")
        self.assertTrue(first["key"].startswith("sk-orion-"))
        with server.connect() as db:
            key_row = db.execute("SELECT id,token_hash FROM api_keys WHERE prefix=?", (first["prefix"],)).fetchone()
        first["id"] = key_row["id"]
        stored = key_row["token_hash"]
        self.assertEqual(stored, server.token_digest(first["key"]))
        self.assertNotEqual(stored, first["key"])

        with patch.object(server, "RPM_LIMIT", 1), patch.object(server, "DAILY_LIMIT", 100):
            status, _, _ = self.request("GET", "/v1/models", headers={"Authorization": "Bearer " + first["key"]})
            self.assertEqual(status, 200)
            status, raw, _ = self.request("GET", "/v1/models", headers={"Authorization": "Bearer " + second["key"]})
            self.assertEqual(status, 429, raw)

        status, raw, _ = self.dashboard_post(cookie, csrf, "/dashboard/api/keys/revoke", {"id": first["id"]})
        self.assertEqual(status, 200, raw)
        status, _, _ = self.request("GET", "/v1/models", headers={"Authorization": "Bearer " + first["key"]})
        self.assertEqual(status, 401)

    def test_http_token_metering_aggregates_across_account_keys(self):
        cookie, csrf = self.dashboard_session()
        first = self.create_key(cookie, csrf, "token-meter-one")
        second = self.create_key(cookie, csrf, "token-meter-two")
        messages = [{"role": "user", "content": "hello"}]
        per_request = server.approximate_tokens(messages)
        body = {"model": "orion-synthexis", "messages": messages, "max_tokens": 8}
        pseudo_answer = {
            "choices": [{"message": {"content": "hello"}}],
            "orion_synthexis": {"tier": "pseudo-ai"},
        }
        headers = {"Authorization": "Bearer " + first["key"]}
        with patch.object(server, "INPUT_TPM_LIMIT", per_request * 2 - 1), \
             patch.object(server, "OUTPUT_TPM_LIMIT", 10_000), \
             patch.object(server, "post_json", return_value=(pseudo_answer, None)) as post:
            status, raw, _ = self.request("POST", "/v1/chat/completions", body=body, headers=headers)
            self.assertEqual(status, 200, raw)
            headers["Authorization"] = "Bearer " + second["key"]
            status, raw, _ = self.request("POST", "/v1/chat/completions", body=body, headers=headers)
            self.assertEqual(status, 429, raw)
            self.assertIn("estimated token quota exceeded across all API keys", raw.decode())
        self.assertEqual(post.call_count, 1)

    def test_http_account_opt_in_reaches_noauth_router(self):
        cookie, csrf = self.dashboard_session()
        key = self.create_key(cookie, csrf, "routing")
        with patch.dict(os.environ, {
            "ORION_NOAUTH_PROVIDERS": '[{"id":"ai-horde","base_url":"https://oai.aihorde.net/v1","model":"public-model"}]',
        }):
            seen_provider_calls = []

            def fake_post(url, payload, *, bearer="", extra_headers=None):
                if "8766" in url:
                    return {"choices": [{"message": {"content": "No verified answer."}}], "orion_synthexis": {"tier": "no-match"}}, None
                if "oai.aihorde.net" in url:
                    seen_provider_calls.append((url, payload, extra_headers))
                    return {"choices": [{"message": {"content": "Provider answer"}}]}, None
                if "8767" in url:
                    return {"choices": [{"message": {"content": "Local fallback"}}]}, None
                self.fail("unexpected backend URL: " + url)

            headers = {"Authorization": "Bearer " + key["key"]}
            request_body = {"model": "orion-synthexis", "messages": [{"role": "user", "content": "hello"}]}
            with patch.object(server, "post_json", side_effect=fake_post), patch.object(server, "external_url_is_public", return_value=True):
                status, raw, _ = self.request("POST", "/v1/chat/completions", body=request_body, headers=headers)
                self.assertEqual(status, 200, raw)
                self.assertEqual(json.loads(raw)["orion_synthexis"]["tier"], "gguf")
                self.assertEqual(seen_provider_calls, [])

                status, raw, _ = self.dashboard_post(cookie, csrf, "/dashboard/api/account/noauth", {"enabled": True})
                self.assertEqual(status, 200, raw)

                status, raw, _ = self.request("POST", "/v1/chat/completions", body=request_body, headers=headers)
                self.assertEqual(status, 200, raw)
                self.assertEqual(json.loads(raw)["orion_synthexis"]["tier"], "no-auth-provider")

            self.assertEqual(len(seen_provider_calls), 1)
            self.assertEqual(seen_provider_calls[0][2]["X-Title"], "Orion-Synthexis")

    def test_http_ovh_terms_acceptance_is_versioned_and_provider_id_stays_private(self):
        cookie, csrf = self.dashboard_session()
        key = self.create_key(cookie, csrf, "ovh-routing")
        ovh = {
            "id": "ovhcloud-ai-endpoints",
            "base_url": "https://eu.api.endpoints.kepler.ai.cloud.ovh.net/v1",
            "model": "public-model",
            "terms_url": "https://www.ovhcloud.com/en/terms/",
            "terms_version": "appendix-10-2026-12",
        }
        env = {"ORION_BYOK_PROVIDERS": json.dumps([ovh]), "ORION_NOAUTH_PROVIDERS": "[]"}
        provider_calls = []

        def fake_post(url, payload, *, bearer="", extra_headers=None):
            if "8766" in url:
                return {"choices": [{"message": {"content": "No verified answer."}}], "orion_synthexis": {"tier": "no-match"}}, None
            if "8767" in url:
                return {"choices": [{"message": {"content": "Local fallback"}}]}, None
            provider_calls.append((url, bearer))
            return {"choices": [{"message": {"content": "OVH answer"}}]}, None

        api_headers = {
            "Authorization": "Bearer " + key["key"],
            "X-Orion-Provider": "ovhcloud-ai-endpoints",
            "X-Orion-Provider-Key": "caller-provider-secret",
        }
        body = {"model": "orion-synthexis", "messages": [{"role": "user", "content": "hello"}]}
        with patch.dict(os.environ, env), patch.object(server, "post_json", side_effect=fake_post), \
             patch.object(server, "external_url_is_public", return_value=True):
            status, raw, _ = self.request("POST", "/v1/chat/completions", body=body, headers=api_headers)
            self.assertEqual(status, 200, raw)
            result = json.loads(raw)
            self.assertEqual(result["orion_synthexis"]["tier"], "gguf")
            self.assertEqual(result["orion_synthexis"]["routing_trace"][1]["outcome"], "terms_not_accepted")
            self.assertNotIn("ovhcloud-ai-endpoints", raw.decode())
            self.assertNotIn("caller-provider-secret", raw.decode())
            self.assertEqual(provider_calls, [])

            status, raw, _ = self.request("GET", "/dashboard/api/state", headers={"Cookie": cookie})
            self.assertEqual(status, 200, raw)
            item = json.loads(raw)["required_provider_terms"][0]
            self.assertEqual(item["id"], "ovhcloud-ai-endpoints")
            self.assertEqual(item["terms_version"], "appendix-10-2026-12")
            self.assertFalse(item["accepted"])

            status, raw, _ = self.dashboard_post(cookie, csrf, "/dashboard/api/account/provider-terms", {
                "provider_id": "ovhcloud-ai-endpoints", "terms_version": "old-version", "accepted": True,
            })
            self.assertEqual(status, 400, raw)
            self.assertEqual(provider_calls, [])

            status, raw, _ = self.dashboard_post(cookie, csrf, "/dashboard/api/account/provider-terms", {
                "provider_id": "ovhcloud-ai-endpoints", "terms_version": "appendix-10-2026-12", "accepted": True,
            })
            self.assertEqual(status, 200, raw)

            status, raw, _ = self.request("POST", "/v1/chat/completions", body=body, headers=api_headers)
            self.assertEqual(status, 200, raw)
            result = json.loads(raw)
            self.assertEqual(result["choices"][0]["message"]["content"], "OVH answer")
            self.assertEqual(result["orion_synthexis"]["external_processing"], "third-party-ai-service")
            self.assertNotIn("ovhcloud-ai-endpoints", raw.decode())
            self.assertNotIn("OVHcloud", raw.decode())
            self.assertEqual(len(provider_calls), 1)
            self.assertEqual(provider_calls[0][1], "caller-provider-secret")

            status, raw, _ = self.dashboard_post(cookie, csrf, "/dashboard/api/account/provider-terms", {
                "provider_id": "ovhcloud-ai-endpoints", "terms_version": "appendix-10-2026-12", "accepted": False,
            })
            self.assertEqual(status, 200, raw)
            status, raw, _ = self.request("POST", "/v1/chat/completions", body=body, headers=api_headers)
            self.assertEqual(status, 200, raw)
            self.assertEqual(json.loads(raw)["orion_synthexis"]["routing_trace"][1]["outcome"], "terms_not_accepted")
            self.assertEqual(len(provider_calls), 1)

    def test_http_invalid_provider_configuration_errors_are_generic(self):
        cookie, csrf = self.dashboard_session()
        key = self.create_key(cookie, csrf, "invalid-config")
        private_name = "operator-private-provider-name"
        invalid_registry = [{"id": private_name, "base_url": "https://provider.example/v1", "model": "m"}]
        env = {"ORION_BYOK_PROVIDERS": json.dumps(invalid_registry), "ORION_NOAUTH_PROVIDERS": "[]"}
        with patch.dict(os.environ, env), patch.object(server, "post_json", return_value=(
            {"choices": [{"message": {"content": "No verified answer."}}], "orion_synthexis": {"tier": "no-match"}}, None
        )):
            status, raw, _ = self.request(
                "POST", "/v1/chat/completions",
                body={"messages": [{"role": "user", "content": "hello"}]},
                headers={
                    "Authorization": "Bearer " + key["key"],
                    "X-Orion-Provider": private_name,
                    "X-Orion-Provider-Key": "private-key",
                },
            )
            self.assertEqual(status, 503, raw)
            self.assertEqual(json.loads(raw)["error"], "external routing configuration is invalid")
            self.assertNotIn(private_name, raw.decode())
            self.assertNotIn("provider.example", raw.decode())

            status, raw, _ = self.request("GET", "/dashboard/api/state", headers={"Cookie": cookie})
            self.assertEqual(status, 503, raw)
            self.assertEqual(json.loads(raw)["error"], "external routing configuration is invalid")
            self.assertNotIn(private_name, raw.decode())
            self.assertNotIn("provider.example", raw.decode())

    def test_http_learning_and_community_preferences_default_on_and_can_be_opted_out(self):
        cookie, csrf = self.dashboard_session()
        status, raw, _ = self.request("GET", "/dashboard/api/state", headers={"Cookie": cookie})
        self.assertEqual(status, 200, raw)
        state = json.loads(raw)
        self.assertTrue(state["community_contributions_opt_in"])
        self.assertFalse(state["community_contributions_active"])
        self.assertTrue(state["on_host_learning_enabled"])
        self.assertTrue(state["chimera_memory_enabled"])

        status, page, _ = self.request("GET", "/dashboard", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertIn(b"manual, local-only review queue", page)
        self.assertIn(b"never reads raw chats", page)
        self.assertIn(b"No pack is submitted over the network", page)
        self.assertIn(b"shared by accounts using this host", page)

        status, raw, _ = self.dashboard_post(cookie, csrf, "/dashboard/api/account/community", {"enabled": False})
        self.assertEqual(status, 200, raw)
        self.assertFalse(json.loads(raw)["community_contributions_opt_in"])
        self.assertFalse(json.loads(raw)["active"])
        self.assertEqual(json.loads(raw)["status"], "local-only")
        self.assertEqual(json.loads(raw)["cleared_records"], 0)
        status, raw, _ = self.dashboard_post(cookie, csrf, "/dashboard/api/account/on-host-learning", {"enabled": False})
        self.assertEqual(status, 200, raw)
        self.assertFalse(json.loads(raw)["on_host_learning_enabled"])
        status, raw, _ = self.request("GET", "/dashboard/api/state", headers={"Cookie": cookie})
        self.assertEqual(status, 200, raw)
        state = json.loads(raw)
        self.assertFalse(state["community_contributions_opt_in"])
        self.assertFalse(state["on_host_learning_enabled"])
        self.assertTrue(state["chimera_memory_enabled"])
        self.assertFalse(state["community_contributions_active"])
        status, raw, _ = self.dashboard_post(cookie, csrf, "/dashboard/api/community/upload", {"records": ["private chat"]})
        self.assertEqual(status, 404, raw)

    def test_http_community_packs_are_local_reviewed_selected_and_account_scoped(self):
        admin_cookie, admin_csrf = self.dashboard_session()
        first = {
            "question": "What is 6 times 7?", "answer": "42", "source": "human_authored",
            "provenance": "fixture import", "evidence": ["tests::arithmetic"],
            "caveats": "Fixture only.",
            "verification": {"status": "local_verifier_passed", "verifier_id": community_packs.VERIFIER_ID, "score": 0.95},
        }
        second = dict(first, question="What is 7 times 8?", answer="56")
        unverified = dict(first, question="Candidate only?", answer="not staged")
        unverified["verification"] = {"status": "candidate_unverified", "verifier_id": None, "score": None}
        pack = {"format": community_packs.PACK_FORMAT, "version": 1, "records": [first, second, unverified]}

        status, raw, _ = self.request("POST", "/dashboard/api/community/import", body={"pack": pack})
        self.assertEqual(status, 401, raw)
        status, raw, _ = self.request("POST", "/dashboard/api/community/import", body={"pack": pack}, headers={"Cookie": admin_cookie})
        self.assertEqual(status, 403, raw)

        status, raw, _ = self.dashboard_post(admin_cookie, admin_csrf, "/dashboard/api/community/import", {"pack": pack})
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw), {"added": 2, "skipped_unverified": 1, "skipped_duplicate": 0, "skipped_limit": 0})
        status, raw, _ = self.request("GET", "/dashboard/api/state", headers={"Cookie": admin_cookie})
        self.assertEqual(status, 200, raw)
        admin_records = json.loads(raw)["community_records"]
        self.assertEqual(len(admin_records), 2)
        record_id, unselected_id = admin_records[0]["id"], admin_records[1]["id"]
        self.assertFalse(admin_records[0]["selected"])

        status, raw, _ = self.dashboard_post(admin_cookie, admin_csrf, "/dashboard/api/community/metadata", {
            "id": record_id, "provenance": "Reviewed locally; source checked.",
            "evidence": "tests::checked\ndocs/arithmetic.md", "caveats": "Only this arithmetic example.",
        })
        self.assertEqual(status, 200, raw)
        status, raw, _ = self.dashboard_post(admin_cookie, admin_csrf, "/dashboard/api/community/select", {"id": record_id, "selected": True})
        self.assertEqual(status, 200, raw)
        status, raw, _ = self.dashboard_post(admin_cookie, admin_csrf, "/dashboard/api/community/export", {})
        self.assertEqual(status, 200, raw)
        exported = json.loads(raw)["pack"]["records"]
        self.assertEqual(len(exported), 1)
        self.assertEqual(exported[0]["question"], "What is 6 times 7?")
        self.assertEqual(exported[0]["provenance"], "Reviewed locally; source checked.")
        self.assertEqual(exported[0]["evidence"], ["tests::checked", "docs/arithmetic.md"])
        self.assertEqual(exported[0]["caveats"], "Only this arithmetic example.")
        self.assertNotIn("What is 7 times 8?", raw.decode())
        self.assertNotIn("not staged", raw.decode())

        tenant_password = "community tenant password 12345"
        status, raw, _ = self.dashboard_post(admin_cookie, admin_csrf, "/dashboard/api/users", {
            "username": "community-tenant", "password": tenant_password,
        })
        self.assertEqual(status, 201, raw)
        tenant_cookie, tenant_csrf = self.dashboard_session("community-tenant", tenant_password)
        status, raw, _ = self.request("GET", "/dashboard/api/state", headers={"Cookie": tenant_cookie})
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw)["community_records"], [])
        status, raw, _ = self.dashboard_post(tenant_cookie, tenant_csrf, "/dashboard/api/community/select", {"id": record_id, "selected": True})
        self.assertEqual(status, 404, raw)
        status, raw, _ = self.dashboard_post(tenant_cookie, tenant_csrf, "/dashboard/api/community/delete", {"id": record_id})
        self.assertEqual(status, 404, raw)
        status, raw, _ = self.dashboard_post(tenant_cookie, tenant_csrf, "/dashboard/api/community/import", {"pack": pack})
        self.assertEqual(status, 200, raw)

        status, raw, _ = self.dashboard_post(admin_cookie, admin_csrf, "/dashboard/api/account/community", {"enabled": False})
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw)["cleared_records"], 2)
        status, raw, _ = self.dashboard_post(admin_cookie, admin_csrf, "/dashboard/api/community/export", {})
        self.assertEqual(status, 403, raw)
        status, raw, _ = self.request("GET", "/dashboard/api/state", headers={"Cookie": admin_cookie})
        self.assertEqual(json.loads(raw)["community_records"], [])
        status, raw, _ = self.request("GET", "/dashboard/api/state", headers={"Cookie": tenant_cookie})
        self.assertEqual(status, 200, raw)
        self.assertEqual(len(json.loads(raw)["community_records"]), 2)

    def test_http_learning_and_community_preferences_are_tenant_isolated(self):
        admin_cookie, admin_csrf = self.dashboard_session()
        tenant_password = "isolated tenant password 12345"
        status, raw, _ = self.dashboard_post(
            admin_cookie, admin_csrf, "/dashboard/api/users",
            {"username": "learning-tenant", "password": tenant_password},
        )
        self.assertEqual(status, 201, raw)
        tenant_cookie, tenant_csrf = self.dashboard_session("learning-tenant", tenant_password)
        tenant_key = self.create_key(tenant_cookie, tenant_csrf, "isolated-learning")
        status, raw, _ = self.request("GET", "/dashboard/api/state", headers={"Cookie": tenant_cookie})
        self.assertEqual(status, 200, raw)
        tenant_state = json.loads(raw)
        self.assertTrue(tenant_state["community_contributions_opt_in"])
        self.assertTrue(tenant_state["on_host_learning_enabled"])
        self.assertTrue(tenant_state["chimera_memory_enabled"])

        status, raw, _ = self.dashboard_post(
            tenant_cookie, tenant_csrf, "/dashboard/api/account/community", {"enabled": False}
        )
        self.assertEqual(status, 200, raw)
        status, raw, _ = self.dashboard_post(
            tenant_cookie, tenant_csrf, "/dashboard/api/account/on-host-learning", {"enabled": False}
        )
        self.assertEqual(status, 200, raw)
        status, raw, _ = self.request("GET", "/dashboard/api/state", headers={"Cookie": tenant_cookie})
        self.assertEqual(status, 200, raw)
        tenant_state = json.loads(raw)
        self.assertFalse(tenant_state["community_contributions_opt_in"])
        self.assertFalse(tenant_state["on_host_learning_enabled"])
        self.assertTrue(tenant_state["chimera_memory_enabled"])

        core_calls = []
        pseudo_miss = {
            "choices": [{"message": {"content": "No verified answer."}}],
            "orion_synthexis": {"tier": "no-match"},
        }
        gguf_answer = {"choices": [{"message": {"content": "local answer"}}]}

        def fake_core_post(url, payload, *, bearer="", extra_headers=None):
            core_calls.append((url, payload))
            return (pseudo_miss if "8766" in url else gguf_answer), None

        with patch.object(server, "post_json", side_effect=fake_core_post):
            status, raw, _ = self.request(
                "POST", "/v1/chat/completions",
                body={"messages": [{"role": "user", "content": "tenant-private prompt"}]},
                headers={"Authorization": "Bearer " + tenant_key["key"]},
            )
        self.assertEqual(status, 200, raw)
        self.assertEqual(["pseudo" if "8766" in url else "gguf" for url, _ in core_calls], ["pseudo", "gguf"])
        self.assertFalse(core_calls[0][1]["pseudo_generation_memory"])
        self.assertFalse(core_calls[0][1]["post_answer_training"])
        self.assertFalse(core_calls[1][1]["pseudo_generation_memory"])
        self.assertFalse(core_calls[1][1]["post_answer_training"])
        self.assertTrue(core_calls[1][1]["session_state"])

        status, raw, _ = self.request("GET", "/dashboard/api/state", headers={"Cookie": admin_cookie})
        self.assertEqual(status, 200, raw)
        admin_state = json.loads(raw)
        self.assertTrue(admin_state["community_contributions_opt_in"])
        self.assertTrue(admin_state["on_host_learning_enabled"])
        admin_tenant = next(user for user in admin_state["users"] if user["username"] == "learning-tenant")
        self.assertFalse(admin_tenant["community_contributions_opt_in"])
        self.assertFalse(admin_tenant["on_host_learning_enabled"])

    def test_http_memory_setting_reset_and_delete_are_scoped_and_described(self):
        admin_cookie, admin_csrf = self.dashboard_session()
        tenant_password = "secondary tenant password 12345"
        status, raw, _ = self.dashboard_post(
            admin_cookie, admin_csrf, "/dashboard/api/users",
            {"username": "memory-tenant", "password": tenant_password},
        )
        self.assertEqual(status, 201, raw)
        tenant_cookie, tenant_csrf = self.dashboard_session("memory-tenant", tenant_password)
        status, raw, _ = self.request("GET", "/dashboard/api/state", headers={"Cookie": tenant_cookie})
        self.assertEqual(status, 200, raw)
        tenant_state = json.loads(raw)
        self.assertTrue(tenant_state["community_contributions_opt_in"])
        self.assertTrue(tenant_state["on_host_learning_enabled"])
        self.assertTrue(tenant_state["chimera_memory_enabled"])

        status, raw, _ = self.dashboard_post(
            tenant_cookie, tenant_csrf, "/dashboard/api/account/memory", {"enabled": False}
        )
        self.assertEqual(status, 200, raw)
        self.assertFalse(json.loads(raw)["chimera_memory_enabled"])

        with server.connect() as db:
            tenant_id = db.execute("SELECT id FROM users WHERE username='memory-tenant'").fetchone()["id"]
        seen = []
        with patch.object(server, "reset_core_session", side_effect=lambda user_id, client_session: (seen.append((user_id, client_session)) or (True, ""))):
            status, raw, _ = self.dashboard_post(
                tenant_cookie, tenant_csrf, "/dashboard/api/memory/reset", {"session_id": "shared-client-id"}
            )
        self.assertEqual(status, 200, raw)
        result = json.loads(raw)
        self.assertTrue(result["reset"])
        self.assertIn("empty state", result["message"])
        self.assertIn("empty record remains on disk", result["message"])
        self.assertEqual(seen, [(tenant_id, "shared-client-id")])

        status, page, _ = self.request("GET", "/dashboard", headers={"Cookie": tenant_cookie})
        self.assertEqual(status, 200)
        self.assertIn(b"Delete stored session data", page)
        self.assertIn(b"There is no automatic expiry", page)

        deleted = []
        with patch.object(
            server,
            "delete_core_session",
            side_effect=lambda user_id, client_session: (
                deleted.append((user_id, client_session)) or (True, "")
            ),
        ):
            status, raw, _ = self.dashboard_post(
                tenant_cookie, tenant_csrf, "/dashboard/api/memory/delete", {"session_id": "shared-client-id"}
            )
        self.assertEqual(status, 200, raw)
        result = json.loads(raw)
        self.assertTrue(result["deleted"])
        self.assertIn("unlinked", result["message"])
        self.assertIn("host-shared learner", result["message"])
        self.assertEqual(deleted, [(tenant_id, "shared-client-id")])

        with patch.object(server, "delete_core_session", return_value=(False, "core delete failed")):
            status, raw, _ = self.dashboard_post(
                tenant_cookie, tenant_csrf, "/dashboard/api/memory/delete", {"session_id": "shared-client-id"}
            )
        self.assertEqual(status, 503, raw)
        self.assertNotIn('"deleted": true', raw.decode())

    def test_http_malformed_lengths_return_controlled_400_on_all_post_parsers(self):
        cookie, csrf = self.dashboard_session()
        key = self.create_key(cookie, csrf, "framing")
        cases = [
            ("/login", {"Content-Length": "not-a-number"}),
            ("/logout", {"Cookie": cookie, "Content-Length": "not-a-number"}),
            ("/dashboard/api/keys", {"Cookie": cookie, "X-CSRF-Token": csrf, "Content-Length": "not-a-number"}),
            ("/v1/chat/completions", {"Authorization": "Bearer " + key["key"], "Content-Length": "not-a-number"}),
            ("/login", {"Content-Length": str(server.BODY_LIMIT + 1)}),
        ]
        for path, headers in cases:
            with self.subTest(path=path, headers=headers):
                status, body, _ = self.request("POST", path, headers=headers)
                self.assertEqual(status, 400, body)
                self.assertTrue(json.loads(body).get("error"))

    def test_http_rejects_duplicate_lengths_and_transfer_encoding(self):
        for headers in [
            [("Content-Length", "0"), ("Content-Length", "0")],
            [("Transfer-Encoding", "chunked")],
            [("Transfer-Encoding", "")],
        ]:
            with self.subTest(headers=headers):
                conn = http.client.HTTPConnection("127.0.0.1", self.httpd.server_port, timeout=5)
                try:
                    conn.putrequest("POST", "/login")
                    for name, value in headers:
                        conn.putheader(name, value)
                    conn.endheaders()
                    response = conn.getresponse()
                    self.assertEqual(response.status, 400, response.read())
                finally:
                    conn.close()

    def test_http_truncated_body_returns_controlled_400(self):
        with socket.create_connection(("127.0.0.1", self.httpd.server_port), timeout=5) as conn:
            conn.sendall(b"POST /login HTTP/1.0\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nabc")
            conn.shutdown(socket.SHUT_WR)
            response = b""
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                response += chunk
        self.assertIn(b"400 Bad Request", response)

    def test_http_one_account_cannot_revoke_another_accounts_key(self):
        admin_cookie, admin_csrf = self.dashboard_session()
        user_password = "secondary tenant password 12345"
        status, raw, _ = self.dashboard_post(
            admin_cookie,
            admin_csrf,
            "/dashboard/api/users",
            {"username": "tenant-two", "password": user_password},
        )
        self.assertEqual(status, 201, raw)

        tenant_cookie, tenant_csrf = self.dashboard_session("tenant-two", user_password)
        tenant_key = self.create_key(tenant_cookie, tenant_csrf, "private")
        with server.connect() as db:
            key_id = db.execute("SELECT id FROM api_keys WHERE prefix=?", (tenant_key["prefix"],)).fetchone()["id"]

        status, raw, _ = self.dashboard_post(
            admin_cookie, admin_csrf, "/dashboard/api/keys/revoke", {"id": key_id}
        )
        self.assertEqual(status, 404, raw)
        status, _, _ = self.request(
            "GET", "/v1/models", headers={"Authorization": "Bearer " + tenant_key["key"]}
        )
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
