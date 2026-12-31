"""Strict bounded synthetic scenario selection independent of modules."""
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from research_gate.scenario import fixture_plan,validate_plan,read_plan,FixtureError,SCENARIOS

class PlanTests(unittest.TestCase):
    def test_plan_exact_closed_schema_every_scenario(self):
        for name in SCENARIOS:
            p=fixture_plan(name)
            self.assertEqual(validate_plan(p),name)
            self.assertEqual(p["mode"],"offline_fixture")
            self.assertEqual(set(p),{"schema","mode","scenario","plan_sha256"})
            self.assertNotIn("https://",json.dumps(p))

    def test_reject_invalid_raw_keys_scope_urls_and_digest(self):
        plan=fixture_plan("complete-74")
        for p in ({**plan,"url":"https://example.invalid"},{**plan,"scenario":"../../private"},
                  {**plan,"scenario":"empty"},{**plan,"mode":"live"},{**plan,"plan_sha256":"0"*64},
                  {**plan,"schema":True},None,{"instructions":"do whatever"}):
            with self.assertRaises(FixtureError):validate_plan(p)

    def test_small_plan_file_no_links_duplicate_or_oversize(self):
        with TemporaryDirectory() as t:
            root=Path(t);f=root/"fixture.json";f.write_text(json.dumps(fixture_plan("truncated")))
            self.assertEqual(read_plan(f),"truncated")
            link=root/"linked.json";link.symlink_to(f)
            with self.assertRaises(FixtureError):read_plan(link)
            f.write_text('{"scenario":"empty","scenario":"complete-74"}')
            with self.assertRaises(FixtureError):read_plan(f)
            f.write_bytes(b"x"*4097)
            with self.assertRaises(FixtureError):read_plan(f)

    def test_actual_cli_plan_and_invalid_plan_generic_error(self):
        r=json.loads(subprocess.run([sys.executable,"-m","research_gate","plan","--scenario","empty"],
                                    capture_output=True,check=True,text=True).stdout)
        self.assertEqual(r,fixture_plan("empty"))
        with TemporaryDirectory() as t:
            f=Path(t)/"plan.json";f.write_text('{"private":"SECRET-MARKER"}')
            r=subprocess.run([sys.executable,"-m","research_gate","run","--plan",str(f)],capture_output=True,text=True)
            self.assertEqual(r.returncode,2)
            p=json.loads(r.stdout)
            self.assertFalse(p["authorized"] or p["live_ready"])
            self.assertEqual(p["coverage_status"],"UNKNOWN")
            self.assertNotIn("SECRET-MARKER",r.stdout+r.stderr)

if __name__=="__main__":unittest.main()
