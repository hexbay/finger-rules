import sys
import tempfile
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

from finger_rules_payload import scan_rules


class PayloadScanTest(unittest.TestCase):
    def test_uses_file_stem_and_ignores_non_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "http").mkdir()
            (root / ".codex" / "rules").mkdir(parents=True)

            def write(relative_path, name):
                path = root / relative_path
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(
                    yaml.safe_dump(
                        [
                            {
                                "name": name,
                                "matchers": [
                                    {
                                        "part": "body",
                                        "type": "word",
                                        "words": ["sample"],
                                    }
                                ],
                            }
                        ],
                        sort_keys=False,
                    ),
                    encoding="utf-8",
                )

            write("http/demo.yaml", "Demo")
            write("http/info.yaml", "Index-Of")
            write(".codex/rules/demo.yaml", "Demo")

            rules = scan_rules(root)

        self.assertEqual(list(rules), ["demo"])
        self.assertEqual(len(rules["demo"]), 1)
        self.assertEqual(rules["demo"][0]["file_vendor"], "demo")


if __name__ == "__main__":
    unittest.main()
