"""The release gate must fail closed on unexpected compile dependencies."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

class GateTest(unittest.TestCase):
    def test_new_edges(self):
        spec = importlib.util.spec_from_file_location("gate", ROOT / "tools/check_io_boundary.py")
        assert spec and spec.loader
        gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        core = {"omnid.net", "omnid.history", "omnid.boundary.ifconfig"}
        self.assertFalse(gate.forbidden("omnid.privsep", "omnid.net", core))
        self.assertTrue(gate.forbidden("omnid.cli", "omnid.net", core))
        self.assertTrue(gate.forbidden("omnid.net", "omnid.sys", core))
        self.assertTrue(gate.forbidden("omnid.boundary.ifconfig", "omnid.csys", core))
        self.assertTrue(gate.forbidden("omnid.boundary.ifconfig", "ada.text_io", core))
        self.assertFalse(gate.forbidden("omnid.ifconfig_exec", "omnid.boundary.ifconfig", core))
        self.assertTrue(gate.forbidden("omnid.cli", "omnid.boundary.internal", core))

    def test_migrated_arms_use_only_the_boundary(self):
        spec = importlib.util.spec_from_file_location("gate", ROOT / "tools/check_io_boundary.py")
        assert spec and spec.loader
        gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        body = (ROOT / "ada/src/omnid-privsep.adb").read_text()
        self.assertFalse(gate.bad_interface_arms(body))
        bad = body.replace('return Run_Checked (If_Boundary.Show (U (R.Iface)));',
                           'return Run_Rsp (IFCONFIG, Args);')
        self.assertNotEqual(body, bad)
        self.assertTrue(gate.bad_interface_arms(bad))

if __name__ == "__main__":
    unittest.main()
