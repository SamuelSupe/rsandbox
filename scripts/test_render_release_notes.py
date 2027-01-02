"""Unit tests for scripts/render-release-notes.py."""

import importlib.util
import pathlib
import unittest

_MOD_PATH = pathlib.Path(__file__).with_name("render-release-notes.py")
_SPEC = importlib.util.spec_from_file_location("render_release_notes", _MOD_PATH)
assert _SPEC and _SPEC.loader
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)


class RenderReleaseNotesTests(unittest.TestCase):
    def test_valid_render_and_idempotent_update(self) -> None:
        out = mod.render(
            "Intro\n",
            "https://github.com/org/rsandbox/",
            "v1.2.3-rc.1",
            "https://github.com/org/rsandbox/actions/runs/1",
            "https://github.com/org/rsandbox/actions/runs/2",
            "https://github.com/org/rsandbox/actions/runs/3",
        )
        self.assertIn("https://github.com/org/rsandbox/releases/download/v1.2.3-rc.1/rsandbox-v1.2.3-rc.1-linux-amd64.tar.gz", out)
        self.assertIn('archive="rsandbox-v1.2.3-rc.1-linux-$arch.tar.gz"', out)
        updated = mod.render(
            out,
            "https://github.com/org/rsandbox",
            "v1.2.4",
            "https://github.com/org/rsandbox/actions/runs/4",
            "https://github.com/org/rsandbox/actions/runs/5",
        )
        self.assertIn("v1.2.4", updated)
        self.assertNotIn("v1.2.3-rc.1", updated)

    def test_rejects_invalid_tag_injection(self) -> None:
        for bad_tag in ("1.2.3", "v1.2", 'v1.0.0";id;"', "v1.0.0$(id)", "v1.0.0\nrm -rf /", ""):
            with self.assertRaises(ValueError):
                mod.render(
                    "",
                    "https://github.com/org/rsandbox",
                    bad_tag,
                    "https://github.com/org/rsandbox/runs/1",
                    "https://github.com/org/rsandbox/runs/2",
                )

    def test_rejects_non_https_or_malformed_urls(self) -> None:
        bad_urls = (
            "http://github.com/org/rsandbox",
            "javascript:alert(1)",
            "https://user:pass@github.com/org/rsandbox",
            "https://github.com/org/rsandbox) [x](https://evil.example",
            "https://github.com/org/rsandbox\nevil",
        )
        for bad in bad_urls:
            with self.assertRaises(ValueError):
                mod.render(
                    "",
                    bad,
                    "v1.0.0",
                    "https://github.com/org/rsandbox/runs/1",
                    "https://github.com/org/rsandbox/runs/2",
                )
            with self.assertRaises(ValueError):
                mod.render(
                    "",
                    "https://github.com/org/rsandbox",
                    "v1.0.0",
                    bad,
                    "https://github.com/org/rsandbox/runs/2",
                )
            with self.assertRaises(ValueError):
                mod.render(
                    "",
                    "https://github.com/org/rsandbox",
                    "v1.0.0",
                    "https://github.com/org/rsandbox/runs/1",
                    "https://github.com/org/rsandbox/runs/2",
                    bad,
                )


if __name__ == "__main__":
    unittest.main()
