import subprocess
import tempfile
import unittest
from pathlib import Path
from rights_gate import inventory, changes


class Review(unittest.TestCase):
    def test_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(['git','init','-q'], cwd=root, check=True)
            (root/'SOURCE-SHA256SUMS').write_text('')
            def add(name, data):
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
                subprocess.run(['git','add','-f','--',name],cwd=root,check=True)
            src = 'CaptureTest/Example.swift'
            add(src,b'import Foundation')
            original = inventory(root)
            self.assertEqual(original,inventory(root))
            for name, data in [('Package.resolved', b'{}'), ('Lib.xcframework/Lib', b'\0binary'),
                               ('CaptureTest/icon.png', b'\0picture'), ('Podfile',b'pod "Other"'),
                               ('tools/requirements.txt',b'example==1.2'),
                               (src,b'// SPDX-License-Identifier: AGPL-3.0-only\nimport Other')]:
                before = inventory(root)
                add(name,data)
                after = inventory(root)
                self.assertEqual(changes(before['files'],after['files']),[name])
            self.assertIn([src,1],after['notice_locations'])
            self.assertIn('example==1.2',after['build_pins'])
            self.assertIn('Other',after['apple_imports_or_review'])
            self.assertEqual(changes({'a':1},{}),['a'])
            (root/src).unlink()
            (root/src).symlink_to(root/'Podfile')
            with self.assertRaises(ValueError):
                inventory(root)


if __name__ == '__main__':
    unittest.main()
