import unittest,pathlib
import core

class InstallerRecoveryTests(unittest.TestCase):
    def test_nonzero_complete_baseline(self):
        old=pathlib.Path("old.exe");new=pathlib.Path("new.exe")
        paths,complete=core.recovery_candidates(({old:(1,2)},True),({old:(1,2),new:(3,4)},True),9)
        self.assertEqual(paths,[new]);self.assertTrue(complete)
        result=core.installer_result(9,"confirmed",(paths,complete))
        self.assertEqual(result["launcher_exit"],9)
        self.assertIn("설치 성공 미확인",core.installer_result_summary(result))
    def test_nonzero_incomplete_baseline(self):
        new=pathlib.Path("unknown.exe")
        self.assertEqual(core.recovery_candidates(({},False),({new:(3,4)},True),1),([],False))
    def test_success_behavior_retained(self):
        p=pathlib.Path("new.exe")
        self.assertEqual(core.recovery_candidates(({},False),({p:(3,4)},True),0),([p],False))
