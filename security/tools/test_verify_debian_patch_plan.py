"""Standard-library regression tests for static Debian metadata proof."""
import copy
import json
from pathlib import Path
import runpy
import tempfile
import unittest

api = runpy.run_path(str(Path(__file__).with_name("verify_debian_patch_plan.py")))


def package(name, version="1", **fields):
    return {"Package": name, "Version": version, "Architecture": "amd64", "Status": "install ok installed", **fields}


class PatchPlanTests(unittest.TestCase):
    def test_debian_version_ordering(self):
        compare = api["compare_versions"]
        ordered = ["1~~", "1~~a", "1~", "1", "1a", "1+", "1.1", "1.2", "1.10", "2", "1:1", "2:1"]
        for before, after in zip(ordered, ordered[1:]):
            self.assertLess(compare(before, after), 0, (before, after))
            self.assertGreater(compare(after, before), 0)
        for left, right in (("1", "1-0"), ("1.001", "1.1"), ("0:1", "1")):
            self.assertEqual(compare(left, right), 0)
        self.assertLess(compare("2.36-9+deb12u14", "2.36-9+deb12u15"), 0)
        self.assertLess(compare("3.5.10-1~deb13u1", "3.5.10-1"), 0)

    def test_unsupported_versions_fail(self):
        for value in ("", "v1", "1:foo", "a:1", "1:", "1-", "1_2", "1:2:3", "1 é", "1\n"):
            with self.assertRaises(ValueError, msg=value):
                api["split_version"](value)

    def test_control_duplicate_and_orphan_continuation(self):
        for text in ("Package: aa\npackage: bb\n", " continuation\n", "not-a-field\n"):
            with self.assertRaises(ValueError):
                api["parse_stanzas"](text)

    def test_upgrade_preserves_reverse_dependencies(self):
        base = [package("libaa"), package("app", Depends="libaa (<< 2)")]
        errors, _ = api["verify_closure"](base, [package("libaa", "2")])
        self.assertTrue(any("unsatisfied Depends" in error for error in errors))
        base[1]["Depends"] = "missing | libaa (>= 1)"
        self.assertEqual(api["verify_closure"](base, [package("libaa", "2")])[0], [])

    def test_versioned_and_unversioned_provides(self):
        base = [package("libaa", Provides="virtual-aa (= 1)"), package("app", Depends="virtual-aa (>= 1)")]
        self.assertEqual(api["verify_closure"](base, [package("libaa", "2", Provides="virtual-aa (= 2)")])[0], [])
        self.assertTrue(api["verify_closure"](base, [package("libaa", "2", Provides="virtual-aa")])[0])

    def test_reverse_conflicts_and_breaks(self):
        for field in ("Conflicts", "Breaks"):
            base = [package("libaa"), package("app", **{field: "libaa (>= 2)"})]
            errors, _ = api["verify_closure"](base, [package("libaa", "2")])
            self.assertTrue(any(field in error for error in errors))

    def test_replaces_does_not_authorize_removal(self):
        base = [package("libaa"), package("app")]
        self.assertTrue(api["verify_closure"](base, [package("libaa", "2", Conflicts="app", Replaces="app")])[0])

    def test_self_virtual_conflict_exception(self):
        base = [package("libaa", Provides="virtual-aa", Conflicts="virtual-aa")]
        self.assertEqual(api["verify_closure"](base, [package("libaa", "2", Provides="virtual-aa", Conflicts="virtual-aa")])[0], [])
        base.append(package("libbb", Provides="virtual-aa"))
        self.assertTrue(api["verify_closure"](base, [package("libaa", "2", Provides="virtual-aa", Conflicts="virtual-aa")])[0])

    def test_predepends_requires_previous_and_unpacked_version(self):
        base = [package("libaa"), package("app")]
        patches = [package("libaa", "2"), package("app", "2", **{"Pre-Depends": "libaa (>= 2)"})]
        self.assertTrue(any("before unpack" in error for error in api["verify_closure"](base, patches)[0]))
        base[0]["Version"] = "2"
        patches[0]["Version"] = "3"
        self.assertEqual(api["verify_closure"](base, patches)[0], [])

    def test_unpack_intermediate_conflict_cannot_hide_in_final_state(self):
        base = [package("libaa"), package("libbb")]
        aa, bb = package("libaa", "2"), package("libbb", "2", Breaks="libaa (<< 2)")
        self.assertTrue(any("Unpack libbb" in error for error in api["verify_closure"](base, [bb, aa])[0]))
        self.assertEqual(api["verify_closure"](base, [aa, bb])[0], [])

    def test_unsupported_relationships_and_architecture_fail(self):
        for field, value in (("Depends", "libaa [amd64]"), ("Depends", "libaa:any"),
                             ("Provides", "virtual-aa (>= 1)"), ("Conflicts", "libaa | libbb"), ("Depends", "libaa,")):
            with self.assertRaises(ValueError):
                api["relationships"](value, field)
        for change in ({"Architecture": "arm64"}, {"Status": "install ok unpacked"}):
            with self.assertRaises(ValueError):
                api["verify_closure"]([package("libaa", **change)], [package("libaa", "2")])

    def test_new_packages_and_downgrades_fail(self):
        for patch in (package("libaa", "1"), package("libaa", "0.9"), package("libbb", "2")):
            self.assertTrue(api["verify_closure"]([package("libaa")], [patch])[0])

    def test_current_complete_plan_and_mutations(self):
        root = Path(__file__).resolve().parents[2]
        original = api["verify"](root)
        self.assertEqual(original["errors"], [])
        self.assertFalse(original["patchesApplied"])
        self.assertFalse(original["runtimeValidated"])
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            for rel in original["inputs"]:
                path = temporary / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((root / rel).read_bytes())
            rel = "security/evidence/bookworm-patch-controls.json"
            data = api["read_json"](temporary / rel)
            for mutate in (lambda p: p["packages"].pop(),
                           lambda p: p["packages"][0]["control"].update(Depends="missing"),
                           lambda p: p["packages"][0].update(url="https://unreviewed.example/package.deb")):
                changed = copy.deepcopy(data)
                mutate(changed)
                (temporary / rel).write_text(json.dumps(changed))
                self.assertTrue(api["verify"](temporary)["errors"])

    def test_script_and_signature_evidence_are_bound(self):
        root = Path(__file__).resolve().parents[2]
        images = api["read_json"](root / "security/evidence/reviewed-images.json")
        self.assertEqual(api["validate_script_reviews"](root, images), [])
        self.assertEqual(api["validate_patch_authentication"](root, images), [])
        paths = set(api["verify"](root)["inputs"])
        paths.update({"backend/Dockerfile", "frontend/Dockerfile", "frontend/pnpm-workspace.yaml",
                      "security/evidence/debian-maintainer-script-review.json", "security/evidence/debian-new-scripts-review.json",
                      "security/evidence/debian-signature-reverification.json"})
        paths.update("security/evidence/" + image + suffix for image in ("node", "python")
                     for suffix in ("-amd64-manifest.json", "-amd64-config.json"))
        paths.update("security/evidence/" + suite + "-security-InRelease" for suite in ("bookworm", "trixie"))
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            for rel in paths:
                destination = temporary / rel
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes((root / rel).read_bytes())
            new_path = temporary / "security/evidence/debian-new-scripts-review.json"
            original = api["read_json"](new_path)
            for mutate in (lambda r: r["packages"].pop(),
                           lambda r: r["packages"][0]["reviewedMembers"]["postinst"].update(sha256="b" * 64)):
                changed = copy.deepcopy(original)
                mutate(changed)
                new_path.write_text(json.dumps(changed))
                self.assertTrue(api["validate_script_reviews"](temporary, images))
            new_path.write_text(json.dumps(original))
            old_path = temporary / "security/evidence/debian-maintainer-script-review.json"
            old = api["read_json"](old_path)
            old["images"]["node"]["registeredTriggerFiles"]["var/lib/dpkg/triggers/Unincorp"]["text"] = "unreviewed"
            old_path.write_text(json.dumps(old))
            self.assertTrue(api["validate_script_reviews"](temporary, images))
            signature_path = temporary / "security/evidence/debian-signature-reverification.json"
            signature = api["read_json"](signature_path)
            signature["suites"]["bookworm"]["packagesBytes"] += 1
            signature_path.write_text(json.dumps(signature))
            self.assertTrue(api["validate_patch_authentication"](temporary, images))


if __name__ == "__main__":
    unittest.main()
