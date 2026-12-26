import pathlib,tempfile,unittest
import core
class PrefixTests(unittest.TestCase):
    def test_alias_and_separate(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d);real=p/'real';real.mkdir();alias=p/'alias';alias.symlink_to(real,target_is_directory=True)
            active={'a':core.prefix_key(real)}
            self.assertEqual(core.shared_prefix_owner(alias,active,'b'),'a')
            self.assertEqual(core.shared_prefix_owner(real/'.',active,'b'),'a')
            self.assertIsNone(core.shared_prefix_owner(real,active,'a'))
            self.assertIsNone(core.shared_prefix_owner(p/'separate',active,'b'))
    def test_dispatch_identity_frozen(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d);first=p/'first';second=p/'second';first.mkdir();second.mkdir()
            alias=p/'alias';alias.symlink_to(first,target_is_directory=True)
            active={'a':core.prefix_key(alias)}
            alias.unlink();alias.symlink_to(second,target_is_directory=True)
            self.assertEqual(core.shared_prefix_owner(first,active,'b'),'a')
            self.assertIsNone(core.shared_prefix_owner(alias,active,'b'))
