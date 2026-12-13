import sys
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

from utils import (  # noqa: E402
    find_ech_preset_ip_conflicts,
    match_preset_key,
    reconcile_ech_preset_ips,
)

X_ECH = ["^(.+\\.)?x\\.com$"]
X_OFFICIAL = {"^(.+\\.)?x\\.com$": {"172.67.172.22": True}}


def _cfg(preset, ech=None):
    server = {"preSetIpList": preset}
    if ech is not None:
        server["dns"] = {"ech": {"preSetIpDomains": ech}}
    return {"server": server}


class EchPresetTest(unittest.TestCase):
    def test_null_key_is_ignored(self):
        preset = {"x.com": None, "*.x.com": None, **X_OFFICIAL}
        self.assertEqual(match_preset_key(preset, "x.com"), "^(.+\\.)?x\\.com$")
        self.assertEqual(match_preset_key(preset, "foo.x.com"), "^(.+\\.)?x\\.com$")

    def test_reconcile_removes_exact_and_fast_keys(self):
        source = _cfg({"x.com": {"151.101.2.146": True}, "*.x.com": {"151.101.2.146": True}})
        official = _cfg(X_OFFICIAL, X_ECH)
        self.assertEqual(reconcile_ech_preset_ips(source, official), 2)
        self.assertEqual(source["server"]["preSetIpList"], {})

    def test_reconcile_removes_upstream_regex_subdomain(self):
        source = _cfg({"^foo\\.x\\.com$": {"151.101.2.146": True}})
        official = _cfg(X_OFFICIAL, X_ECH)
        self.assertEqual(reconcile_ech_preset_ips(source, official), 1)
        self.assertEqual(source["server"]["preSetIpList"], {})

    def test_reconcile_removes_numeric_regex_subdomain(self):
        # Copilot 在 PR #96 指出：这个正则没有单一代表主机，但仍能匹配
        # foo123.x.com，不能留在上游层。
        source = _cfg({"^foo[0-9]+\\.x\\.com$": {"151.101.2.146": True}})
        official = _cfg(X_OFFICIAL, X_ECH)
        self.assertEqual(reconcile_ech_preset_ips(source, official), 1)
        self.assertEqual(source["server"]["preSetIpList"], {})

    def test_reconcile_removes_character_class_pipe(self):
        # 字符类里的 | 是普通字符，不是多分支；键仍然指向 ECH 子域。
        source = _cfg({"^foo[a|b][0-9]+\\.x\\.com$": {"151.101.2.146": True}})
        official = _cfg(X_OFFICIAL, X_ECH)
        self.assertEqual(reconcile_ech_preset_ips(source, official), 1)
        self.assertEqual(source["server"]["preSetIpList"], {})

    def test_reconcile_keeps_broad_regex(self):
        # 同时覆盖无关站点的正则不能因为能匹配 x.com 就被删除；
        # 最终冲突检查会兜底。
        source = _cfg({"^.*(youtube|x)\\.com$": {"151.101.2.146": True}})
        official = _cfg(X_OFFICIAL, X_ECH)
        self.assertEqual(reconcile_ech_preset_ips(source, official), 0)
        self.assertIn("^.*(youtube|x)\\.com$", source["server"]["preSetIpList"])

    def test_reconcile_keeps_alternation_regex(self):
        # Copilot 在 PR #97 指出：多分支正则的最后一个分支虽然以 .x.com
        # 结尾，但不能整体删除，否则另一条分支会丢预设。
        source = _cfg({"^bar\\.example$|^foo[0-9]+\\.x\\.com$": {"151.101.2.146": True}})
        official = _cfg(X_OFFICIAL, X_ECH)
        self.assertEqual(reconcile_ech_preset_ips(source, official), 0)
        self.assertIn(
            "^bar\\.example$|^foo[0-9]+\\.x\\.com$", source["server"]["preSetIpList"]
        )

    def test_reconcile_keeps_subdomain_of_exact_ech(self):
        # ECH 规则只覆盖 greasyfork.org，不覆盖 foo.greasyfork.org；
        # 不能仅凭基域名就把子域的预设删掉。
        source = _cfg({"^foo[0-9]+\\.greasyfork\\.org$": {"151.101.2.146": True}})
        official = _cfg({"greasyfork.org": {"96.126.98.220": True}}, ["greasyfork.org"])
        self.assertEqual(reconcile_ech_preset_ips(source, official), 0)
        self.assertIn(
            "^foo[0-9]+\\.greasyfork\\.org$", source["server"]["preSetIpList"]
        )

    def test_reconcile_keeps_youtube_alternation_regex(self):
        # Copilot 评论里的原例：| 守卫会让它保留。
        source = _cfg({"^youtube\\.com$|^foo[0-9]+\\.x\\.com$": {"151.101.2.146": True}})
        official = _cfg(X_OFFICIAL, X_ECH)
        self.assertEqual(reconcile_ech_preset_ips(source, official), 0)
        self.assertIn(
            "^youtube\\.com$|^foo[0-9]+\\.x\\.com$", source["server"]["preSetIpList"]
        )

    def test_reconcile_keeps_null_disabled_key(self):
        source = _cfg({"x.com": None})
        official = _cfg(X_OFFICIAL, X_ECH)
        self.assertEqual(reconcile_ech_preset_ips(source, official), 0)
        self.assertEqual(source["server"]["preSetIpList"], {"x.com": None})

    def test_reconcile_replaces_same_key_value(self):
        source = _cfg(
            {"^(.+\\.)?x\\.com$": {"151.101.2.146": True, "172.67.172.22": True}}
        )
        official = _cfg(X_OFFICIAL, X_ECH)
        self.assertEqual(reconcile_ech_preset_ips(source, official), 1)
        self.assertEqual(
            source["server"]["preSetIpList"]["^(.+\\.)?x\\.com$"],
            {"172.67.172.22": True},
        )

    def test_conflict_detects_upstream_regex_subdomain(self):
        final = _cfg({"^foo\\.x\\.com$": {"151.101.2.146": True}, **X_OFFICIAL})
        official = _cfg(X_OFFICIAL, X_ECH)
        conflicts = find_ech_preset_ip_conflicts(final, official)
        self.assertTrue(
            any(
                host == "foo.x.com" and final_key == "^foo\\.x\\.com$"
                for _, host, final_key, _ in conflicts
            )
        )

    def test_conflict_detects_numeric_regex_subdomain(self):
        final = _cfg({"^foo[0-9]+\\.x\\.com$": {"151.101.2.146": True}, **X_OFFICIAL})
        official = _cfg(X_OFFICIAL, X_ECH)
        conflicts = find_ech_preset_ip_conflicts(final, official)
        self.assertTrue(
            any(
                host in ("foo1.x.com", "foo123.x.com")
                and final_key == "^foo[0-9]+\\.x\\.com$"
                for _, host, final_key, _ in conflicts
            )
        )

    def test_conflict_ignores_null(self):
        final = _cfg({"x.com": None, **X_OFFICIAL})
        official = _cfg(X_OFFICIAL, X_ECH)
        self.assertEqual(find_ech_preset_ip_conflicts(final, official), [])

    def test_conflict_does_not_flag_equal_value(self):
        final = _cfg({"x.com": {"172.67.172.22": True}, **X_OFFICIAL})
        official = _cfg(X_OFFICIAL, X_ECH)
        self.assertEqual(find_ech_preset_ip_conflicts(final, official), [])


if __name__ == "__main__":
    unittest.main()
