"""Deterministic tests: fake keys and fake network only."""
import base64
import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock

import update_manifest as um

KEY = "0123456789abcdef"
IV = "fedcba9876543210"
NOW = 1_800_000_000  # 2027-01-15 UTC


def enc(plain, key=KEY, iv=IV):
    out = subprocess.run(
        ["openssl", "enc", "-e", "-aes-128-cbc", "-K", key.encode().hex(), "-iv", iv.encode().hex()],
        input=plain.encode(), capture_output=True, check=True).stdout
    return base64.b64encode(out).decode()


def wrap_old(obj, key=KEY, iv=IV):
    """Inverse of Alternatives.decode mode 1 (wrapped_iv)."""
    inner = enc(json.dumps(obj), key, iv)
    return base64.b64encode(um.swap(inner[::-1]).encode()).decode()


def wrap_playz(obj):
    """Inverse of the new PlayZ outer layer: 5 junk chars, base64, swap, reverse."""
    b64 = base64.b64encode((wrap_old(obj) + "ab@cd").encode()).decode()
    return um.swap(b64)[::-1]


CFG = {"id": 103, "name": "PlayZ TV", "key": KEY, "wrapped_iv": IV}


class CodecTest(unittest.TestCase):
    def test_swap_is_involution(self):
        self.assertEqual(um.swap("abcde"), "badce")
        self.assertEqual(um.swap(um.swap("abcde")), "abcde")

    def test_wrapped_iv_mode(self):
        self.assertEqual(um.decode(wrap_old([{"a": 1}]), CFG), [{"a": 1}])

    def test_playz_new_layer(self):
        self.assertEqual(um.decode_playz(wrap_playz([{"a": 2}]), CFG), [{"a": 2}])

    def test_playz_falls_back_to_old_format(self):
        self.assertEqual(um.decode_playz(wrap_old([{"a": 3}]), CFG), [{"a": 3}])

    def test_cricfy_and_sportzfy_envelope_order(self):
        params = {"catalog_key": KEY, "catalog_iv": IV}
        inner = base64.b64encode(json.dumps([{"a": 4}]).encode()).decode()
        wrapped = enc(um.swap(inner[::-1])) + "abcdefghijklmnop"
        cricfy = base64.b64encode(um.swap(wrapped[::-1]).encode()).decode()
        sportzfy = um.swap(base64.b64encode(wrapped.encode()).decode()[::-1])
        self.assertEqual(um.cricfy_catalog(cricfy, params), [{"a": 4}])
        self.assertEqual(um.sportzfy_catalog(sportzfy, params), [{"a": 4}])

    def test_bad_body_raises(self):
        with self.assertRaises(ValueError):
            um.decode("bm90IGVuY3J5cHRlZA==", CFG)


class EventTest(unittest.TestCase):
    def test_current_events_only(self):
        def row(**kw):
            return {"event": json.dumps(dict({"links": "x.txt"}, **kw))}
        rows = [
            row(date="15/01/2027", time="00:00:00", end_date="16/01/2027", end_time="00:00:00"),
            row(date="01/01/2027", end_date="02/01/2027"),
            row(date="01/01/2027"),  # no end, started >24h ago
            row(visible=False),
            {"event": json.dumps({"links": ""})},
        ]
        self.assertEqual(len(um.current_events(rows, NOW)), 1)

    def test_split_backups(self):
        self.assertEqual(um.split_urls('["a.example","https://b.example/x/"]'),
                         ["https://a.example", "https://b.example/x/"])
        self.assertEqual(um.split_urls("a.example, b.example"), ["https://a.example", "https://b.example"])


def fake_http(routes):
    def http(url, headers=None, data=None, timeout=10, limit=6_000_000):
        value = routes.get(url)
        if value is None:
            raise um.FetchError("network")
        if isinstance(value, int):
            raise um.FetchError("http_%d" % value)
        return (value.encode() if isinstance(value, str) else value), "text/plain"
    return http


def event_rows():
    return [{"event": json.dumps({"links": "e/1.txt", "date": "15/01/2027",
                                  "end_date": "16/01/2027"})}]


class ProviderTest(unittest.TestCase):
    def test_tflix_prefers_base_url_with_slash(self):
        cfg = {"id": 104, "name": "TFlix", "key": KEY, "wrapped_iv": IV, "config_url": "https://rc.example/", "app_id": "x"}
        routes = {
            "https://rc.example/": json.dumps({"entries": {"api_url": "https://old.example/",
                                                           "base_url": "https://new.example/app-data"}}),
            "https://new.example/app-data/events.txt": wrap_old(event_rows()),
        }
        with mock.patch.object(um, "http", fake_http(routes)):
            entry = um.probe_alternative(cfg, NOW).entry
        self.assertEqual(entry["api_url"], "https://new.example/app-data/")
        self.assertTrue(entry["enabled"])
        self.assertEqual(entry["event_count"], 1)

    def test_playz_uses_first_backup_with_200(self):
        cfg = dict(CFG, config_url="https://rc.example/", app_id="x")
        routes = {
            "https://rc.example/": json.dumps({"entries": {"api_url": "https://dead.example/",
                                                           "backup_apis": "also.example, live.example"}}),
            "https://dead.example/events.txt": 403,
            "https://also.example/events.txt": 404,
            "https://live.example/events.txt": wrap_playz(event_rows()),
        }
        with mock.patch.object(um, "http", fake_http(routes)):
            entry = um.probe_alternative(cfg, NOW).entry
        self.assertEqual(entry["api_url"], "https://live.example")
        self.assertTrue(entry["healthy"])

    def test_sportzx_v4_disabled(self):
        cfg = {"id": 109, "name": "SportzX", "api_url": "https://sx.example"}
        body = json.dumps({"data": base64.b64encode(bytes([4]) + bytes(60)).decode()})
        with mock.patch.object(um, "http", fake_http({"https://sx.example/events.json": body})):
            entry = um.probe_alternative(cfg, NOW).entry
        self.assertFalse(entry["enabled"])
        self.assertEqual(entry["reason"], "v4_cipher_unsupported")

    def test_zero_current_events_disabled(self):
        cfg = {"id": 101, "name": "G", "key": KEY, "wrapped_iv": IV, "api_url": "https://g.example"}
        with mock.patch.object(um, "http", fake_http({"https://g.example/events.txt": wrap_old([])})):
            entry = um.probe_alternative(cfg, NOW).entry
        self.assertEqual((entry["enabled"], entry["reason"]), (False, "no_current_events"))

    def test_voltra_network_block_and_http_error(self):
        sources = [{"id": "1", "name": "S", "api_url": "https://s.example"},
                   {"id": "6", "name": "F", "api_url": "https://f.example"}]
        with mock.patch.object(um, "http", fake_http({"https://f.example": 403})):
            out = um.probe_voltra(sources, {})
        self.assertEqual([(s["enabled"], s["reason"]) for s in out],
                         [(False, "network_or_isp_blocked"), (False, "http_403")])


class StreamRulesTest(unittest.TestCase):
    def test_fresh_evidence_overrides_base(self):
        rules = um.build_stream_rules({"live.msnetworks.net": {"bad"}, "bl.rutube.ru": {"ok"},
                                       "193.47.62.55": {"ok", "bad"}, "new.example": {"ok"},
                                       "tencent-cdn.tapmad.com": {"unknown"}})
        self.assertIn("live.msnetworks.net", rules["deprioritized_hosts"])
        self.assertNotIn("live.msnetworks.net", rules["preferred_hosts"])
        self.assertIn("bl.rutube.ru", rules["preferred_hosts"])
        self.assertIn("new.example", rules["preferred_hosts"])
        self.assertNotIn("193.47.62.55", rules["preferred_hosts"] + rules["deprioritized_hosts"])
        self.assertIn("tencent-cdn.tapmad.com", rules["deprioritized_hosts"])
        self.assertIn("no.link", rules["blocked_hosts"])


class GuardTest(unittest.TestCase):
    PROBE = [{"id": 101, "key": "SENSITIVE-KEY-0001", "lora": "SENSITIVE-LORA-002",
              "config_url": "https://rc.example/v1?key=SENSITIVE-API-KEY3",
              "codec": {"catalog_key": "SENSITIVE-CODEC-04"}}]

    def test_forbidden_field_names(self):
        for name in ("key", "iv", "wrapped_iv", "lora", "config_url", "request_token",
                     "certificate_sha256", "app_id", "native_key", "alphabet_to"):
            with self.assertRaises(ValueError, msg=name):
                um.validate_manifest_safe({"alternative_overrides": [{name: "x"}]})

    def test_forbidden_patterns(self):
        for value in ("AIzaFake", "https://firebaseremoteconfig.example", "https://a/?key=1",
                      "ghp_fake", "github_pat_fake"):
            with self.assertRaises(ValueError, msg=value):
                um.validate_manifest_safe({"a": [value]})

    def test_sensitive_values_from_probe_config(self):
        for value in ("SENSITIVE-KEY-0001", "SENSITIVE-LORA-002", "SENSITIVE-API-KEY3", "SENSITIVE-CODEC-04"):
            with self.assertRaises(ValueError, msg=value):
                um.validate_manifest_safe({"reason": "x-" + value}, self.PROBE)
        um.validate_manifest_safe({"schema_version": 1}, self.PROBE)

    def test_leak_is_not_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "manifest.json")
            with self.assertRaises(ValueError):
                um.write_manifest(path, {"x": "SENSITIVE-KEY-0001"}, self.PROBE)
            self.assertEqual(os.listdir(tmp), [])


class AllowlistTest(unittest.TestCase):
    VALID = {"schema_version": 1, "generated_at": "2027-01-15T08:00:00Z", "ttl_seconds": 43200,
             "app_update": dict(um.APP_UPDATE),
             "voltra_sources": [{"id": 1, "name": "S", "headers": {}}],
             "alternative_overrides": [{"id": 101, "name": "G", "backup_apis": []}],
             "stream_rules": {"preferred_hosts": ["a.example"], "deprioritized_hosts": [],
                              "blocked_hosts": ["no.link"]}}

    def reject(self, mutate):
        manifest = json.loads(json.dumps(self.VALID))
        mutate(manifest)
        with self.assertRaises(ValueError) as caught:
            um.validate_manifest_safe(manifest)
        return str(caught.exception)

    def test_valid_manifest_accepted(self):
        um.validate_manifest_safe(self.VALID)

    def test_unknown_field_at_every_level(self):
        for level, pick in (("root", lambda m: m),
                            ("app_update", lambda m: m["app_update"]),
                            ("voltra_sources", lambda m: m["voltra_sources"][0]),
                            ("alternative_overrides", lambda m: m["alternative_overrides"][0]),
                            ("stream_rules", lambda m: m["stream_rules"])):
            with self.subTest(level):
                message = self.reject(lambda m: pick(m).update(extra="x"))
                self.assertIn("unknown field", message)
                self.assertIn(level, message)

    def test_wrong_value_types(self):
        for section, name, value in (("app_update", "version_code", "325"), ("app_update", "version_code", True),
                                     ("app_update", "force", "false"), ("app_update", "apk_url", None),
                                     ("app_update", "changelog", [1]), ("stream_rules", "blocked_hosts", "no.link"),
                                     ("stream_rules", "preferred_hosts", [1])):
            with self.subTest(name=name, value=value):
                self.reject(lambda m: m[section].update({name: value}))

    def test_wrong_item_field_types(self):
        for section, name, value in (
                ("alternative_overrides", "base_url", {"audit_unknown_field": "synthetic"}),
                ("alternative_overrides", "startup_urls", [{"nested": "bad"}]),
                ("alternative_overrides", "backup_apis", [["https://x"]]),
                ("alternative_overrides", "id", True),
                ("alternative_overrides", "event_count", "3"),
                ("alternative_overrides", "healthy", 1),
                ("voltra_sources", "headers", {"Referer": {"nested": "bad"}}),
                ("voltra_sources", "headers", {1: "x"}),
                ("voltra_sources", "headers", []),
                ("voltra_sources", "api_url", ["https://x"]),
                ("voltra_sources", "enabled", "true"),
                ("voltra_sources", "display_order", False),
                ("app_update", "changelog", ["a"])):
            with self.subTest(name=name, value=value):
                message = self.reject(lambda m: m[section][0].update({name: value}) if section != "app_update"
                                      else m[section].update({name: value}))
                self.assertIn("wrong type in %s: %s" % (section, name), message)

    def test_wrong_root_values(self):
        for name, value in (("schema_version", True), ("schema_version", 2), ("ttl_seconds", 0),
                            ("ttl_seconds", True), ("generated_at", ""), ("generated_at", "yesterday"),
                            ("generated_at", {"nested": "bad"})):
            with self.subTest(name=name, value=value):
                self.reject(lambda m: m.update({name: value}))

    def test_wrong_container_types(self):
        for name, value in (("app_update", []), ("stream_rules", []), ("voltra_sources", {}),
                            ("alternative_overrides", ["x"])):
            with self.subTest(name):
                self.reject(lambda m: m.update({name: value}))


class CliTest(unittest.TestCase):
    PROBE = [{"id": 101, "name": "G", "key": KEY, "wrapped_iv": IV, "api_url": "https://g.example"}]
    VOLTRA = [{"id": "2", "name": "PPV", "api_url": "https://p.example"}]

    def run_main(self, tmp, routes, *extra):
        for name, value in (("probe.json", self.PROBE), ("voltra.json", self.VOLTRA)):
            with open(os.path.join(tmp, name), "w") as f:
                json.dump(value, f)
        out = os.path.join(tmp, "manifest.json")
        with mock.patch.object(um, "http", fake_http(routes)), mock.patch("builtins.print"), \
                mock.patch.object(um.time, "time", return_value=NOW):
            code = um.main(["--local-config", os.path.join(tmp, "probe.json"),
                            "--voltra-fallback", os.path.join(tmp, "voltra.json"), "--output", out, *extra])
        return code, out

    ROUTES = {"https://g.example/events.txt": wrap_old(event_rows())}

    def test_writes_contract_and_preserves_app_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out = self.run_main(tmp, self.ROUTES, "--changelog", "custom")
            self.assertEqual(code, 0)
            code, out = self.run_main(tmp, self.ROUTES, "--version-code", "325")
            with open(out) as f:
                m = json.load(f)
        self.assertEqual(m["schema_version"], 1)
        self.assertEqual(m["ttl_seconds"], 43200)
        self.assertEqual(m["generated_at"], "2027-01-15T08:00:00Z")
        self.assertEqual((m["app_update"]["changelog"], m["app_update"]["version_code"],
                          m["app_update"]["min_version_code"]), ("custom", 325, 324))
        self.assertEqual(m["alternative_overrides"][0]["event_count"], 1)
        self.assertNotIn(KEY, json.dumps(m))

    def test_previous_app_update_is_projected(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, out = self.run_main(tmp, self.ROUTES)
            with open(out) as f:
                m = json.load(f)
            m["app_update"]["stray"] = "x"
            with open(out, "w") as f:
                json.dump(m, f)
            code, _ = self.run_main(tmp, self.ROUTES)
            self.assertEqual(code, 0)
            with open(out) as f:
                self.assertEqual(set(json.load(f)["app_update"]), set(um.APP_UPDATE))

    def test_blackout_keeps_previous_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, out = self.run_main(tmp, self.ROUTES)
            with open(out) as f:
                before = f.read()
            code, _ = self.run_main(tmp, {})
            self.assertNotEqual(code, 0)
            with open(out) as f:
                self.assertEqual(f.read(), before)
            code, _ = self.run_main(tmp, {}, "--allow-empty")
            self.assertEqual(code, 0)

    def test_validate_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, out = self.run_main(tmp, self.ROUTES)
            with mock.patch("builtins.print"):
                self.assertEqual(um.main(["--validate-only", out]), 0)
                with open(out, "w") as f:
                    f.write('{"lora":"x"}')
                self.assertNotEqual(um.main(["--validate-only", out]), 0)


if __name__ == "__main__":
    unittest.main()
