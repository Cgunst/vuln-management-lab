"""Offline reporting tests. Run: python3 -m unittest discover -s tests"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCANNER = Path(__file__).resolve().parents[1] / 'scanner' / 'vuln_scan.sh'
PACKAGE = 'Package: example\nStatus: install ok installed\nVersion: 1\n\n'


class PackageCoverage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.out = self.home / 'result'
        self.bin = self.home / 'bin'
        self.bin.mkdir()
        self.stub('curl', 'exit 1')
        self.stub('trivy', 'exit 0')
        self.stub('ssh', '''
case "$*" in
    *dpkg/status*) printf '%s' "$DATA"; exit "$RESULT" ;;
    *os-release*) printf 'ID=debian\\n' ;;
esac''')

    def stub(self, name, script):
        file = self.bin / name
        file.write_text('#!/bin/sh\n' + script + '\n')
        file.chmod(0o700)

    def run_sample(self, data='', count=1, result=0, kind='LXC', parent='source',
                   scope='guests', omit_last=False):
        inventory = self.home / 'sample.json'
        guests = [dict(id=f'sample-{i}', node='sample', vmid=i, type=kind,
                       node_ip=parent) for i in range(count)]
        if omit_last:
            guests[-1]['node_ip'] = ''
        inventory.write_text(json.dumps({'guests': guests, 'docker_containers': []}))
        env = dict(HOME=str(self.home), PATH=os.pathsep.join([str(self.bin), os.defpath]),
                   BIN=str(self.bin), INVENTORY=str(inventory), CONFIG=str(self.home / 'unused'),
                   DATA=data, RESULT=str(result))
        command = ['sh', str(SCANNER), '--scope', scope, '--out', str(self.out)]
        proc = subprocess.run(command, cwd=self.home, env=env, capture_output=True,
                              text=True, timeout=15)
        summary = self.out / 'summary.json'
        self.assertTrue(summary.is_file(), proc.stderr)
        return proc, json.loads(summary.read_text())

    def test_empty_inventories_are_counted(self):
        proc, report = self.run_sample(count=2)
        self.assertEqual(proc.returncode, 3, proc.stderr)
        self.assertIn('INCOMPLETE: missing package data for 2', proc.stdout)
        self.assertNotIn('OK', proc.stdout)
        self.assertEqual(report['guest_package_status'], 'INCOMPLETE')
        self.assertEqual(report['guests_missing_package_data'], 2)
        self.assertEqual(len(report['guests_skipped']), 2)

    def test_complete_package_input(self):
        proc, report = self.run_sample(PACKAGE)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(report['guest_package_status'], 'OK')
        self.assertEqual(report['guests_missing_package_data'], 0)
        self.assertNotIn('INCOMPLETE', proc.stdout)

    def test_missing_parent_counts_once(self):
        proc, report = self.run_sample(PACKAGE, parent='')
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(report['guests_missing_package_data'], 1)
        self.assertEqual(len(report['guests_skipped']), 1)

    def test_failed_read_with_nonempty_output(self):
        proc, report = self.run_sample(PACKAGE, result=1)
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(report['guests_missing_package_data'], 1)

    def test_unusable_input_is_not_coverage(self):
        for data in ('  \n', 'not package data\n', 'Package: example\n',
                     'Package: example\n\nVersion: 1\n'):
            with self.subTest(data=data):
                proc, report = self.run_sample(data)
                self.assertEqual(proc.returncode, 3)
                self.assertEqual(report['guests_missing_package_data'], 1)

    def test_old_file_cannot_cover_a_missing_read(self):
        previous, _ = self.run_sample(PACKAGE)
        self.assertEqual(previous.returncode, 0)
        proc, report = self.run_sample(kind='VM')
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(report['guests_missing_package_data'], 1)

    def test_image_only_run_ignores_previous_skips(self):
        previous, _ = self.run_sample()
        self.assertEqual(previous.returncode, 3)
        proc, report = self.run_sample(scope='images')
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(report['guest_package_status'], 'NOT_REQUESTED')
        self.assertEqual(report['guests_missing_package_data'], 0)
        self.assertNotIn('INCOMPLETE', proc.stdout)

    def test_images_only_isolated_from_guest_results(self):
        raw = self.out / 'raw'
        raw.mkdir(parents=True)
        previous = raw / 'p3-guest-sample-0.json'
        previous.write_text(json.dumps({'ArtifactName': 'previous', 'Results': []}))
        (raw / 'p3-img-sample.json').write_text(
            json.dumps({'ArtifactName': 'image', 'Results': []}))
        (self.out / 'node-kernels.tsv').write_text('previous\tUNKNOWN\n')
        proc, report = self.run_sample(scope='images')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(set(report['assets']), {'image'})
        self.assertEqual(report['scan_scope'], 'images')
        self.assertEqual(report['guests_planned'], 0)
        self.assertEqual(report['guest_package_status'], 'NOT_REQUESTED')
        self.assertEqual(report['mixed_release_guests'], [])
        self.assertEqual(report['host_kernels']['nodes'], [])
        self.assertTrue(previous.is_file())

    def test_only_missing_inputs_count_in_a_full_run(self):
        proc, report = self.run_sample(PACKAGE, count=2, scope='all', omit_last=True)
        self.assertEqual(proc.returncode, 3)
        self.assertIn('INCOMPLETE: missing package data for 1 of 2', proc.stdout)
        self.assertEqual(report['guests_planned'], 2)
        self.assertEqual(report['guests_missing_package_data'], 1)

    def test_old_results_do_not_mask_a_current_gap(self):
        raw = self.out / 'raw'
        raw.mkdir(parents=True)
        saved = raw / 'p3-guest-sample-0.json'
        saved.write_text(json.dumps({'ArtifactName': 'previous', 'Results': []}))
        proc, report = self.run_sample()
        self.assertEqual(proc.returncode, 3)
        self.assertNotIn('previous', report['assets'])
        self.assertTrue(saved.is_file())
