"""Public CLI and direct regressions for independently selected JSON exports."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from research_gate import export_audit as audit

REPO = "example-team/demo-project"
N = 17
SECRET = "<script>private-text-should-never-be-reported</script>"


def metadata(count, *, kind="issue", repo=REPO, number=N):
    data = {"id": 900001, "number": number, "comments": count,
            "url": f"https://api.github.com/repos/{repo}/issues/{number}",
            "html_url": f"https://github.com/{repo}/{'pull' if kind == 'pull' else 'issues'}/{number}",
            "created_at": "2026-01-01T10:00:00Z", "updated_at": "2026-01-03T10:00:00Z",
            "state": "open", "body": SECRET, "title": SECRET}
    if kind == "pull":
        data["pull_request"] = {"html_url": data["html_url"]}
    return data


def comment(i, *, kind="issue", repo=REPO, number=N):
    return {"id": 800000 + i,
            "url": f"https://api.github.com/repos/{repo}/issues/comments/{800000+i}",
            "issue_url": f"https://api.github.com/repos/{repo}/issues/{number}",
            "html_url": f"https://github.com/{repo}/{'pull' if kind == 'pull' else 'issues'}/{number}#issuecomment-{800000+i}",
            "created_at": "2026-01-02T10:00:00Z", "updated_at": "2026-01-03T10:00:00Z",
            "body": SECRET, "user": {"login": SECRET}, "author_association": "NONE"}


class ExportAudit(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.serial = 0

    def write(self, data, raw=False):
        self.serial += 1
        path = self.root / f"{self.serial}-private.json"
        byte_data = data if raw else json.dumps(data).encode("utf-8")
        path.write_bytes(byte_data)
        return str(path), hashlib.sha256(byte_data).hexdigest()

    def run_selected(self, rows, b=74, e=74, *, size=50, kind="issue"):
        return audit.audit(REPO, kind, N, self.write(rows),
                           before=self.write(metadata(b, kind=kind)) if b is not None else None,
                           after=self.write(metadata(e, kind=kind)) if e is not None else None,
                           page_size=size)

    def cli(self, rows, before=74, after=74, *opts, size=50):
        cmd = [sys.executable, "-m", "research_gate", "audit-export", "--repository", REPO,
               "--number", str(N), "--pages", *self.write(rows), "--page-size", str(size)]
        if before is not None:
            cmd.extend(["--before", *self.write(metadata(before))])
        if after is not None:
            cmd.extend(["--after", *self.write(metadata(after))])
        return subprocess.run(cmd + list(opts), capture_output=True, text=True, timeout=20)

    def assert_no_authority(self, report):
        self.assertEqual(report["coverage_status"], "UNKNOWN")
        self.assertEqual(report["live_coverage_status"], "UNKNOWN")
        self.assertFalse(report["authorized"])
        self.assertFalse(report["live_ready"])
        self.assertFalse(report["transport_verified"])
        self.assertFalse(report["source_authenticated"])

    def test_exact_74_matches_only_export(self):
        r = self.run_selected([[comment(i) for i in range(50)], [comment(i) for i in range(50,74)]])
        self.assertEqual(r["export_status"], "RECONCILED_EXPORT")
        self.assertEqual(r["page_counts"], [50,24])
        self.assertEqual(r["observed_count"],74)
        self.assertEqual(r["missing_count_if_stable"],0)
        self.assert_no_authority(r)

    def test_silent_fifty_of_seventy_four(self):
        r = self.run_selected([[comment(i) for i in range(50)]])
        self.assertEqual(r["export_status"],"PARTIAL_EXPORT")
        self.assertEqual(r["missing_count_if_stable"],24)
        self.assert_no_authority(r)

    def test_exact_multiple_page_size(self):
        r = self.run_selected([[comment(i) for i in range(50)]],50,50)
        self.assertEqual(r["export_status"],"RECONCILED_EXPORT")
        self.assert_no_authority(r)

    def test_empty_json_page_only_reconciles_export(self):
        r = self.run_selected([[]],0,0)
        self.assertEqual(r["export_status"],"RECONCILED_EXPORT")
        self.assert_no_authority(r)

    def test_empty_export_with_no_metadata(self):
        r = self.run_selected([[]],None,None)
        self.assertEqual(r["export_status"],"UNKNOWN_METADATA")
        self.assertIsNone(r["missing_count_if_stable"])
        self.assert_no_authority(r)

    def test_missing_after(self):
        r = self.run_selected([[comment(1)]],1,None)
        self.assertEqual(r["export_status"],"UNKNOWN_METADATA")
        self.assertIsNone(r["expected_count_if_stable"])

    def test_count_changed(self):
        r = self.run_selected([[comment(1)]],1,2)
        self.assertEqual(r["export_status"],"UNSTABLE_METADATA")
        self.assertIsNone(r["missing_count_if_stable"])

    def test_same_count_changed_metadata(self):
        a,b = metadata(1),metadata(1)
        b["updated_at"] = "2026-01-03T11:00:00Z"
        r = audit.audit(REPO,"issue",N,self.write([[comment(1)]]),
                        before=self.write(a),after=self.write(b))
        self.assertEqual(r["export_status"],"UNSTABLE_METADATA")

    def test_changed_metadata_id_rejected(self):
        a,b = metadata(1),metadata(1)
        b["id"] += 1
        with self.assertRaisesRegex(audit.ExportError,"metadata_identity_changed"):
            audit.audit(REPO,"issue",N,self.write([[comment(1)]]),before=self.write(a),after=self.write(b))

    def test_more_than_expected(self):
        r = self.run_selected([[comment(1),comment(2)]],1,1)
        self.assertEqual(r["export_status"],"COUNT_CONFLICT")
        self.assertIsNone(r["missing_count_if_stable"])

    def test_pull_conversation_scope(self):
        r = self.run_selected([[comment(1,kind="pull")]],1,1,kind="pull")
        self.assertEqual(r["export_status"],"RECONCILED_EXPORT")
        self.assert_no_authority(r)

    def test_pull_kind_mismatch(self):
        with self.assertRaisesRegex(audit.ExportError,"metadata_scope_mismatch"):
            audit.audit(REPO,"pull",N,self.write([[comment(1,kind="pull")]]),before=self.write(metadata(1)))

    def test_metadata_wrong_number(self):
        with self.assertRaisesRegex(audit.ExportError,"metadata_scope_mismatch"):
            audit.audit(REPO,"issue",N,self.write([[comment(1)]]),before=self.write(metadata(1,number=18)))

    def test_documented_redundant_scope_fields_match(self):
        for kind in ("issue","pull"):
            with self.subTest(kind=kind):
                m=metadata(1,kind=kind)
                m.update(repository_url=f"https://api.github.com/repos/{REPO}",
                         comments_url=m["url"]+"/comments", events_url=m["url"]+"/events",
                         timeline_url=m["url"]+"/timeline", labels_url=m["url"]+"/labels{/name}",
                         repository={"full_name":REPO.upper(),
                                     "url":f"https://api.github.com/repos/{REPO}",
                                     "html_url":f"https://github.com/{REPO}"})
                if kind=="pull":
                    m["pull_request"].update(url=f"https://api.github.com/repos/{REPO}/pulls/{N}",
                                             diff_url=m["html_url"]+".diff",
                                             patch_url=m["html_url"]+".patch")
                r=audit.audit(REPO,kind,N,self.write([[comment(1,kind=kind)]]),
                              before=self.write(m),after=self.write(m))
                self.assertEqual(r["export_status"],"RECONCILED_EXPORT")
                self.assert_no_authority(r)

    def test_foreign_optional_metadata_scope_urls_rejected(self):
        endpoints={"repository_url":"https://api.github.com/repos/other/repo",
                   "comments_url":"https://api.github.com/repos/other/repo/issues/999/comments",
                   "events_url":"https://api.github.com/repos/other/repo/issues/999/events",
                   "timeline_url":"https://api.github.com/repos/other/repo/issues/999/timeline",
                   "labels_url":"https://api.github.com/repos/other/repo/issues/999/labels{/name}"}
        for field,url in endpoints.items():
            with self.subTest(field=field):
                m=metadata(1);m[field]=url
                with self.assertRaisesRegex(audit.ExportError,"metadata_scope_mismatch"):
                    audit.audit(REPO,"issue",N,self.write([[comment(1)]]),
                                before=self.write(m),after=self.write(m))

    def test_foreign_optional_nested_pull_urls_rejected(self):
        endpoints={"url":"https://api.github.com/repos/other/repo/pulls/999",
                   "html_url":"https://github.com/other/repo/pull/999",
                   "diff_url":"https://github.com/other/repo/pull/999.diff",
                   "patch_url":"https://github.com/other/repo/pull/999.patch"}
        for field,url in endpoints.items():
            with self.subTest(field=field):
                m=metadata(1,kind="pull");m["pull_request"][field]=url
                with self.assertRaisesRegex(audit.ExportError,"metadata_scope_mismatch"):
                    audit.audit(REPO,"pull",N,self.write([[comment(1,kind="pull")]]),
                                before=self.write(m),after=self.write(m))

    def test_nested_repository_identity_rejected(self):
        m=metadata(1);m["repository"]={"full_name":"other/repo"}
        with self.assertRaisesRegex(audit.ExportError,"metadata_scope_mismatch"):
            audit.audit(REPO,"issue",N,self.write([[comment(1)]]),before=self.write(m))
        m=metadata(1);m["repository"]={"full_name":REPO,"html_url":"https://github.com/other/repo"}
        with self.assertRaisesRegex(audit.ExportError,"metadata_scope_mismatch"):
            audit.audit(REPO,"issue",N,self.write([[comment(1)]]),before=self.write(m))

    def test_optional_scope_url_query_rejected(self):
        m=metadata(1);m["comments_url"]=m["url"]+"/comments?per_page=1"
        with self.assertRaisesRegex(audit.ExportError,"metadata_scope_mismatch"):
            audit.audit(REPO,"issue",N,self.write([[comment(1)]]),before=self.write(m))

    def test_wrong_comment_scope(self):
        with self.assertRaisesRegex(audit.ExportError,"comment_scope_mismatch"):
            self.run_selected([[comment(1,repo="foreign/other")]])

    def test_pr_review_comment_cannot_pass_as_conversation(self):
        item=comment(1,kind="pull")
        item["url"]=f"https://api.github.com/repos/{REPO}/pulls/comments/{item['id']}"
        with self.assertRaisesRegex(audit.ExportError,"comment_scope_mismatch"):
            self.run_selected([[item]],1,1,kind="pull")

    def test_duplicate_same_page(self):
        with self.assertRaisesRegex(audit.ExportError,"duplicate_or_reordered_comments"):
            self.run_selected([[comment(1),comment(1)]])

    def test_duplicate_between_pages(self):
        with self.assertRaisesRegex(audit.ExportError,"duplicate_or_reordered_comments"):
            self.run_selected([[comment(1)],[comment(1)]],size=1)

    def test_reordered_ids(self):
        with self.assertRaisesRegex(audit.ExportError,"duplicate_or_reordered_comments"):
            self.run_selected([[comment(2),comment(1)]])

    def test_short_nonfinal(self):
        with self.assertRaisesRegex(audit.ExportError,"short_nonfinal_page"):
            self.run_selected([[comment(1)],[comment(2)]],size=2)

    def test_empty_trailing(self):
        with self.assertRaisesRegex(audit.ExportError,"unexpected_empty_page"):
            self.run_selected([[comment(1)],[]],size=1)

    def test_flat_array_rejected(self):
        with self.assertRaisesRegex(audit.ExportError,"invalid_page"):
            self.run_selected([comment(1)])

    def test_zero_page_array_rejected(self):
        with self.assertRaisesRegex(audit.ExportError,"expected_nonempty_slurped_page_array"):
            self.run_selected([])

    def test_api_error_object_rejected(self):
        with self.assertRaisesRegex(audit.ExportError,"expected_nonempty_slurped_page_array"):
            self.run_selected({"message":"API rate limit exceeded"})

    def test_unavailable_body(self):
        c=comment(1);c.pop("body")
        with self.assertRaisesRegex(audit.ExportError,"comment_body_unavailable"):
            self.run_selected([[c]])

    def test_unordered_timestamp(self):
        c=comment(1);c["updated_at"]="2026-01-01T00:00:00Z"
        with self.assertRaisesRegex(audit.ExportError,"timestamp_order"):
            self.run_selected([[c]])

    def test_bad_sha(self):
        path,_=self.write([[comment(1)]])
        with self.assertRaisesRegex(audit.ExportError,"sha256_mismatch"):
            audit.audit(REPO,"issue",N,(path,"0"*64))

    def test_symlink(self):
        path,pin=self.write([[]])
        link=self.root/"link";link.symlink_to(path)
        with self.assertRaisesRegex(audit.ExportError,"nonregular_input"):
            audit.audit(REPO,"issue",N,(link,pin))

    @unittest.skipUnless(hasattr(os,"mkfifo"),"POSIX only")
    def test_fifo_rejected_without_waiting(self):
        fifo=self.root/"pipe";os.mkfifo(fifo)
        with self.assertRaisesRegex(audit.ExportError,"nonregular_input"):
            audit.audit(REPO,"issue",N,(fifo,"0"*64))

    def test_directory_rejected_before_open(self):
        with patch.object(audit.os,"open",wraps=os.open) as op:
            for _ in range(50):
                with self.assertRaisesRegex(audit.ExportError,"nonregular_input"):
                    audit.audit(REPO,"issue",N,(self.root,"0"*64))
            op.assert_not_called()

    def test_fstat_error_closes_fd(self):
        selected=self.write([[]])
        real_close=os.close
        with (patch.object(audit.os,"fstat",side_effect=OSError("private path")),
              patch.object(audit.os,"close",wraps=real_close) as close):
            with self.assertRaisesRegex(audit.ExportError,"input_unavailable"):
                audit.audit(REPO,"issue",N,selected)
            close.assert_called_once()

    def test_input_changed_during_read_rejected(self):
        selected=self.write([[comment(1)]])
        real_read=os.read;changed=False
        def read(fd,count):
            nonlocal changed
            result=real_read(fd,count)
            if not changed:
                changed=True
                Path(selected[0]).write_bytes(b"[]")
            return result
        with patch.object(audit.os,"read",side_effect=read):
            with self.assertRaisesRegex(audit.ExportError,"input_changed"):
                audit.audit(REPO,"issue",N,selected)

    def test_same_bytes_replacement_detected(self):
        selected=self.write([[comment(1)]])
        real_read=os.read;changed=False
        replacement=self.root/"replacement"
        replacement.write_bytes(Path(selected[0]).read_bytes())
        def read(fd,count):
            nonlocal changed
            result=real_read(fd,count)
            if not changed:
                changed=True
                replacement.replace(selected[0])
            return result
        with patch.object(audit.os,"read",side_effect=read):
            with self.assertRaisesRegex(audit.ExportError,"input_changed"):
                audit.audit(REPO,"issue",N,selected)

    def test_over_limit_file(self):
        p=self.root/"large"
        with p.open("wb") as stream:
            stream.truncate(audit.MAX_PAGES_BYTES + 1)
        with self.assertRaisesRegex(audit.ExportError,"input_byte_limit"):
            audit.audit(REPO,"issue",N,(p,"0"*64))

    def test_duplicate_json_key(self):
        with self.assertRaisesRegex(audit.ExportError,"duplicate_json_key"):
            audit.audit(REPO,"issue",N,self.write(b'[[{"x":1,"x":2}]]',raw=True))

    def test_nonfinite_json(self):
        with self.assertRaisesRegex(audit.ExportError,"nonfinite_json"):
            audit.audit(REPO,"issue",N,self.write(b'[[{"x":1e999}]]',raw=True))

    def test_record_limit_bytes(self):
        c=comment(1); c["body"]="☃"*22000
        with self.assertRaisesRegex(audit.ExportError,"comment_body_limit"):
            self.run_selected([[c]])

    def test_too_many_pages(self):
        with self.assertRaisesRegex(audit.ExportError,"expected_nonempty_slurped_page_array"):
            self.run_selected([[comment(i)] for i in range(21)],size=1)

    def test_page_size_bound(self):
        with self.assertRaisesRegex(audit.ExportError,"invalid_page_size"):
            self.run_selected([[comment(1)]],size=101)

    def test_metadata_bool_count(self):
        with self.assertRaisesRegex(audit.ExportError,"invalid_metadata_shape"):
            audit.audit(REPO,"issue",N,self.write([[comment(1)]]),before=self.write(metadata(True)))

    def test_pull_metadata_missing_kind(self):
        m=metadata(1,kind="pull");m.pop("pull_request")
        with self.assertRaisesRegex(audit.ExportError,"metadata_kind_mismatch"):
            audit.audit(REPO,"pull",N,self.write([[comment(1,kind="pull")]]),before=self.write(m))

    def test_metadata_false_empty_count_does_not_pass(self):
        r=self.run_selected([[comment(1)]],0,0)
        self.assertEqual(r["export_status"],"COUNT_CONFLICT")
        self.assert_no_authority(r)

    def test_invalid_utf8(self):
        with self.assertRaisesRegex(audit.ExportError,"invalid_json"):
            audit.audit(REPO,"issue",N,self.write(b"\xff",raw=True))

    def test_missing_file_redacted(self):
        with self.assertRaisesRegex(audit.ExportError,"input_unavailable"):
            audit.audit(REPO,"issue",N,(self.root/"does-not-exist","0"*64))

    def test_redaction_json_and_html(self):
        report=self.run_selected([[comment(1)]],1,1)
        for out in (json.dumps(report),audit.render(report)):
            for raw in (SECRET,"example-team/demo-project","800001","private.json","https://","<script>"):
                self.assertNotIn(raw,out)
        self.assertIn("LIVE",audit.render(report).upper())

    def test_cli_partial_result(self):
        r=self.cli([[comment(i) for i in range(50)]],74,74)
        self.assertEqual(r.returncode,0,r.stderr)
        obj=json.loads(r.stdout)
        self.assertEqual(obj["missing_count_if_stable"],24)
        self.assert_no_authority(obj)

    def test_cli_optin_ci_exit_code(self):
        r=self.cli([[comment(1)]],74,74,"--require-reconciled")
        self.assertEqual(r.returncode,3)
        self.assertEqual(json.loads(r.stdout)["export_status"],"PARTIAL_EXPORT")
        r=self.cli([[comment(1)]],1,1,"--require-reconciled")
        self.assertEqual(r.returncode,0)
        self.assert_no_authority(json.loads(r.stdout))

    def test_cli_invalid_redacted(self):
        r=self.cli([[comment(1)],[comment(1)]],1,1,"--html",size=1)
        self.assertEqual(r.returncode,2)
        self.assertIn("INVALID_EXPORT",r.stdout)
        self.assertNotIn(SECRET,r.stdout)
        self.assertNotIn(str(self.root),r.stdout)
        self.assertEqual(r.stderr,"")

    def test_cli_html(self):
        r=self.cli([[comment(1)]],1,1,"--html")
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn("<!doctype html>",r.stdout)
        self.assertIn("RECONCILED_EXPORT",r.stdout)
        self.assertIn("UNKNOWN",r.stdout)
        self.assertNotIn(SECRET,r.stdout)
        self.assertNotIn("<script>",r.stdout)


if __name__ == "__main__":
    unittest.main()
