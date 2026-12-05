import unittest
from pathlib import Path
from sentinel_core.validate import validate_package
ROOT=Path(__file__).resolve().parents[1]
class PackageTests(unittest.TestCase):
    def test_package_structure(self):
        self.assertEqual(validate_package(ROOT), [])
if __name__=='__main__': unittest.main()
