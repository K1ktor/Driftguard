import json
import os
import tempfile
import unittest

from driftguard import store
from driftguard.store import BaselineError

ENTRIES = {"/etc/hosts": {"type": "file", "sha256": "ab" * 32, "mode": "0o644"}}


class StoreTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.d = self._tmp.name
        self.db = os.path.join(self.d, "nested", "baseline.json")
        self.key = b"secret-key"

    def tearDown(self):
        self._tmp.cleanup()

    def edit(self, fn):
        with open(self.db) as fh:
            doc = json.load(fh)
        fn(doc)
        with open(self.db, "w") as fh:
            json.dump(doc, fh)

    # --- keys -----------------------------------------------------------
    def test_generate_key(self):
        k = os.path.join(self.d, "keys", "key")
        store.generate_key(k)
        if os.name != "nt":
            self.assertEqual(os.stat(k).st_mode & 0o777, 0o600)
        self.assertEqual(len(store.read_key(k)), 64)

    def test_generate_key_refuses_overwrite_unless_forced(self):
        k = os.path.join(self.d, "key")
        store.generate_key(k)
        first = store.read_key(k)
        with self.assertRaises(FileExistsError):
            store.generate_key(k)
        store.generate_key(k, force=True)
        self.assertNotEqual(store.read_key(k), first)

    def test_read_key_missing_or_none(self):
        self.assertIsNone(store.read_key(None))
        self.assertIsNone(store.read_key(os.path.join(self.d, "nope")))

    def test_read_key_empty_file(self):
        k = os.path.join(self.d, "key")
        open(k, "w").close()
        with self.assertRaises(BaselineError):
            store.read_key(k)

    # --- save / load ----------------------------------------------------
    def test_roundtrip_signed(self):
        store.save(self.db, ENTRIES, ["/etc"], self.key)
        doc, signed = store.load(self.db, self.key)
        self.assertTrue(signed)
        self.assertEqual(doc["entries"], ENTRIES)
        self.assertEqual(doc["include"], ["/etc"])
        self.assertIn("host", doc)
        if os.name != "nt":
            self.assertEqual(os.stat(self.db).st_mode & 0o777, 0o600)

    def test_roundtrip_unsigned(self):
        store.save(self.db, ENTRIES, ["/etc"], None)
        doc, signed = store.load(self.db, None)
        self.assertFalse(signed)
        self.assertNotIn("hmac", doc)

    def test_save_leaves_no_temp_files(self):
        store.save(self.db, ENTRIES, [], self.key)
        store.save(self.db, ENTRIES, [], self.key)
        self.assertEqual(os.listdir(os.path.dirname(self.db)), ["baseline.json"])

    def test_missing_baseline(self):
        with self.assertRaisesRegex(BaselineError, "driftguard init") as cm:
            store.load(self.db, self.key)
        self.assertFalse(cm.exception.tamper)

    def test_corrupt_json(self):
        os.makedirs(os.path.dirname(self.db))
        with open(self.db, "w") as fh:
            fh.write("{not json")
        with self.assertRaises(BaselineError) as cm:
            store.load(self.db, None)
        self.assertFalse(cm.exception.tamper)

    def test_wrong_format(self):
        store.save(self.db, ENTRIES, [], None)
        self.edit(lambda d: d.update(format=99))
        with self.assertRaisesRegex(BaselineError, "unsupported"):
            store.load(self.db, None)

    def test_created_timestamp_has_offset(self):
        import re
        store.save(self.db, ENTRIES, [], None)
        created = store.load(self.db, None)[0]["created"]
        self.assertRegex(created, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d$")

    # --- tamper detection -------------------------------------------------
    def assertTamper(self, key):
        with self.assertRaises(BaselineError) as cm:
            store.load(self.db, key)
        self.assertTrue(cm.exception.tamper, str(cm.exception))

    def test_modified_entry_detected(self):
        store.save(self.db, ENTRIES, [], self.key)
        self.edit(lambda d: d["entries"]["/etc/hosts"].update(sha256="00" * 32))
        self.assertTamper(self.key)

    def test_removed_entry_detected(self):
        store.save(self.db, ENTRIES, [], self.key)
        self.edit(lambda d: d["entries"].clear())
        self.assertTamper(self.key)

    def test_changed_metadata_detected(self):
        store.save(self.db, ENTRIES, ["/etc"], self.key)
        self.edit(lambda d: d.update(include=[]))
        self.assertTamper(self.key)

    def test_wrong_key_detected(self):
        store.save(self.db, ENTRIES, [], self.key)
        self.assertTamper(b"other-key")

    def test_signature_stripped_detected(self):
        store.save(self.db, ENTRIES, [], self.key)
        self.edit(lambda d: d.pop("hmac"))
        self.assertTamper(self.key)

    def test_key_removed_detected(self):
        store.save(self.db, ENTRIES, [], self.key)
        self.assertTamper(None)

    def test_key_order_does_not_matter(self):
        store.save(self.db, ENTRIES, [], self.key)
        with open(self.db) as fh:
            doc = json.load(fh)
        with open(self.db, "w") as fh:
            json.dump(dict(reversed(list(doc.items()))), fh)
        self.assertTrue(store.load(self.db, self.key)[1])


if __name__ == "__main__":
    unittest.main()
