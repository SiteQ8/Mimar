"""The page carries its own copy of the engine, so both are given the same models and must answer the same."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from mimar.analyze import analyze
from mimar.cli import main
from mimar.parse import parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "docs", "app", "mimar.js")

# the page's script in a bare context: only the engine is used, nothing is drawn
RUN = """
const vm = require("vm"), fs = require("fs");
const box = { document: { createElement: () => ({ getContext: () => ({}) }) }, addEventListener() {} };
box.window = box;
vm.createContext(box);
vm.runInContext(fs.readFileSync(process.argv[1], "utf8"), box);
const M = box.__MIMAR__, models = JSON.parse(fs.readFileSync(0, "utf8"));
process.stdout.write(JSON.stringify({ answers: models.map((m) => M.analyze(M.parseModel(m))), examples: M.EXAMPLES }));
"""


def _example(name):
    with open(os.path.join(ROOT, "examples", name + ".mimar"), encoding="utf-8") as fh:
        return fh.read()


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class TestPage(unittest.TestCase):
    def run_page(self, models):
        done = subprocess.run(["node", "-e", RUN, SCRIPT], input=json.dumps(models), capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def test_page_and_package_agree(self):
        models = [_example("shop"), _example("shop-hardened"),
                  "zone all trust=5\nentity u in all\nprocess p in all\nstore d in all sensitive\nflow u -> p\nflow p -> d",
                  "zone a trust=0\nstore s in a sensitive\nprocess p in b\nflow p -> ghost\nflow s -> p",
                  "zone net trust=0\nzone data trust=9\nentity a in net\nstore s in data sensitive\nflow s -> a encrypted authenticated",
                  "zone net trust=0\nzone data trust=9\nentity a in net\nstore s in data sensitve label=\"Lane #4\" # note\n"
                  "store t in data label=\u201cCard store\u201d sensitive=yes\nstore u in data label='It is Bob\u2019s' sensitive=no\n"
                  "flow a -> t encrypted=no authenticated=true\nflow a -> u encrypted=perhaps, proto\nflow u -> t label=Bob's"]
        for text, answer in zip(models, self.run_page(models)["answers"]):
            self.assertEqual(json.loads(json.dumps(analyze(parse(text)))), answer)

    def test_page_and_package_refuse_the_same_lines(self):
        for text in ("zone a trust=high", 'zone a trust=0 label="Open', "banana", "flow a->b", "store s on a"):
            with self.assertRaises(ValueError) as refused:
                parse(text)
            done = subprocess.run(["node", "-e", RUN, SCRIPT], input=json.dumps([text]), capture_output=True, text=True)
            self.assertIn("Error: " + str(refused.exception), done.stderr)

    def test_a_model_that_was_half_read_does_not_pass(self):
        for text, code in (("zone a trust=5\nprocess p in a", 0), ("zone a trust=5\nprocess p in a sensitve", 1),
                           ("zone a trust=5\nprocess p in b", 1), ("zone a trust=x", 2)):
            with tempfile.NamedTemporaryFile("w", suffix=".mimar", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(main(["analyze", fh.name]), code, text)

    def test_examples_on_the_page_are_the_files(self):
        examples = self.run_page([])["examples"]
        self.assertEqual(parse(examples["shop"]).to_dict(), parse(_example("shop")).to_dict())
        self.assertEqual(parse(examples["hardened"]).to_dict(), parse(_example("shop-hardened")).to_dict())


if __name__ == "__main__":
    unittest.main()
