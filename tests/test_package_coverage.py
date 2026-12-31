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
        self.stub('trivy', '''
if [ "$1" = rootfs ]; then
    while [ "$#" -gt 0 ]; do
        if [ "$1" = -o ]; then
            printf '{"ArtifactName":"%s","Results":[{"Class":"os-pkgs"}]}' "$3" > "$2"
            exit 0
        fi
        shift
    done
    exit 1
fi''')
        self.stub('ssh', '''
printf 'read\\n' >> "$HOME/calls"
case "$*" in
    *dpkg/status*) printf '%s' "$DATA"; exit "$RESULT" ;;
    *os-release*) printf 'ID=debian\\n' ;;
esac''')

    def stub(self, name, script):
        file = self.bin / name
        file.write_text('#!/bin/sh\n' + script + '\n')
        file.chmod(0o700)

    def run_sample(self, data='', count=1, result=0, kind='LXC', parent='source',
                   scope='guests', omit_last=False, extra=()):
        guests = [dict(id=f'sample-{i}', node='sample', vmid=i, type=kind,
                       node_ip=parent) for i in range(count)]
        if omit_last:
            guests[-1]['node_ip'] = ''
        guests.extend(extra)
        proc = self.invoke(guests, scope, data, result)
        summary = self.out / 'summary.json'
        self.assertTrue(summary.is_file(), proc.stderr)
        return proc, json.loads(summary.read_text())

    def invoke(self, guests, scope, data, result, *options):
        inventory = self.home / 'sample.json'
        inventory.write_text(json.dumps({'guests': guests, 'docker_containers': []}))
        env = dict(HOME=str(self.home), PATH=os.pathsep.join([str(self.bin), os.defpath]),
                   BIN=str(self.bin), INVENTORY=str(inventory), CONFIG=str(self.home / 'unused'),
                   DATA=data, RESULT=str(result))
        command = ['sh', str(SCANNER), '--scope', scope, '--out', str(self.out), *options]
        return subprocess.run(command, cwd=self.home, env=env, capture_output=True,
                              text=True, timeout=15)

    def appliance(self):
        return dict(id='appliance', node='sample', vmid=8, type='VM',
                    node_ip='source', ips=[{'ip': 'secondary'}],
                    package_scan={'status': 'not_supported',
                                  'reason': 'This image has no Debian package database.'})

    def test_not_supported_is_explicit_and_never_contacted(self):
        item = self.appliance()
        proc, report = self.run_sample(count=0, extra=[item])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse((self.home / 'calls').exists())
        self.assertEqual(report['guest_package_status'], 'OK')
        self.assertEqual(report['guests_planned'], 1)
        self.assertEqual(report['guests_not_supported'], 1)
        self.assertEqual(report['not_supported_guests'],
                         [{'id': item['id'], 'reason': item['package_scan']['reason']}])
        self.assertEqual(report['guests_missing_package_data'], 0)
        self.assertIn('not supported 1', proc.stdout)

    def test_invalid_declaration_never_suppresses_a_required_read(self):
        for policy in (None, 'not_supported', {}, {'status': 'not_supported'},
                       {'status': 'not_supported', 'reason': '   '},
                       {'status': 'not_supported', 'reason': 5},
                       {'status': 'unknown', 'reason': 'This is not an exception.'}):
            with self.subTest(policy=policy):
                item = dict(self.appliance(), package_scan=policy)
                proc = self.invoke([item], 'guests', PACKAGE, 0)
                self.assertEqual(proc.returncode, 2)
                self.assertIn('package_scan', proc.stderr)
                self.assertNotIn('INCOMPLETE', proc.stdout)
                self.assertFalse((self.home / 'calls').exists())

    def test_ambiguous_guest_identity_is_rejected(self):
        for item in (dict(self.appliance(), id='other'),
                     dict(self.appliance(), vmid=9)):
            with self.subTest(item=item):
                proc = self.invoke([self.appliance(), item], 'guests', PACKAGE, 0)
                self.assertEqual(proc.returncode, 2)
                self.assertFalse((self.home / 'calls').exists())

    def assert_counts(self, proc, report, scanned, missing, unsupported):
        self.assertEqual(report.get('guests_scanned'), scanned)
        self.assertEqual(report['guests_missing_package_data'], missing)
        self.assertEqual(report['guests_not_supported'], unsupported)
        self.assertEqual(len(report['not_supported_guests']), unsupported)
        self.assertEqual(len(report['guests_skipped']), missing)
        held = len(report['mixed_release_guests'])
        failed = len(report['guest_scan_failures'])
        self.assertEqual(report['guests_planned'],
                         scanned + missing + unsupported + held + failed)
        self.assertIn(f'scanned {scanned} | missing {missing} | not supported {unsupported}',
                      proc.stdout)

    def test_three_distinct_outcomes_in_one_run(self):
        proc, report = self.run_sample(PACKAGE, count=2, omit_last=True,
                                       scope='all', extra=[self.appliance()])
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(report['guest_package_status'], 'INCOMPLETE')
        self.assert_counts(proc, report, 1, 1, 1)
        self.assertEqual(report['guests_skipped'], ['sample-1'])
        self.assertEqual(set(report['assets']), {'sample-0'})

    def test_required_and_unsupported_together_are_not_incomplete(self):
        proc, report = self.run_sample(PACKAGE, extra=[self.appliance()])
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(report['guest_package_status'], 'OK')
        self.assert_counts(proc, report, 1, 0, 1)

    def test_a_failed_read_cannot_declare_an_exception(self):
        item = self.appliance()
        item.pop('package_scan')
        item['os'] = 'appliance'
        proc, report = self.run_sample(count=0, result=1, extra=[item])
        self.assertEqual(proc.returncode, 3)
        self.assertTrue((self.home / 'calls').exists())
        self.assert_counts(proc, report, 0, 1, 0)

    def test_old_results_cannot_count_after_reclassification(self):
        first, _ = self.run_sample(PACKAGE)
        self.assertEqual(first.returncode, 0)
        saved = self.out / 'raw' / 'p3-guest-sample-0.json'
        self.assertTrue(saved.is_file())
        item = dict(self.appliance(), id='sample-0', vmid=0)
        proc, report = self.run_sample(count=0, extra=[item])
        self.assertNotIn('sample-0', report['assets'])
        self.assertTrue(saved.is_file())
        self.assert_counts(proc, report, 0, 0, 1)

    def test_a_failed_scan_is_neither_scanned_nor_missing_input(self):
        first, _ = self.run_sample(PACKAGE)
        self.assertEqual(first.returncode, 0)
        self.stub('trivy', 'exit 1')
        proc, report = self.run_sample(PACKAGE, extra=[self.appliance()])
        self.assertEqual(proc.returncode, 4)
        self.assertEqual(report['guest_package_status'], 'FAILED')
        self.assertNotIn('INCOMPLETE', proc.stdout)
        self.assertFalse(report['assets'])
        self.assertEqual(report['guest_scan_failures'], ['sample-0'])
        self.assert_counts(proc, report, 0, 0, 1)

    def test_preview_discloses_exceptions_without_claiming_a_scan(self):
        for rows in ([], [self.appliance()]):
            with self.subTest(rows=rows):
                proc = self.invoke(rows, 'guests', '', 0, '--dry-run')
                self.assertEqual(proc.returncode, 0)
                self.assertIn(f'not supported {len(rows)}', proc.stdout)
                self.assertFalse((self.home / 'calls').exists())
                self.assertFalse((self.out / 'summary.json').exists())

    def test_image_scope_is_not_a_package_success(self):
        proc, report = self.run_sample(scope='images', extra=[self.appliance()])
        self.assertEqual(proc.returncode, 0)
        self.assertIn('NOT_REQUESTED', proc.stdout)
        self.assert_counts(proc, report, 0, 0, 0)

    def test_repeat_guest_run_demands_a_fresh_list(self):
        item = self.appliance()
        item.pop('package_scan')
        for data, expected in ((PACKAGE, 0), (PACKAGE, 0), ('', 3)):
            with self.subTest(expected=expected):
                proc, report = self.run_sample(data, count=0, extra=[item])
                self.assertEqual(proc.returncode, expected)
                if expected:
                    self.assert_counts(proc, report, 0, 1, 0)
                else:
                    self.assert_counts(proc, report, 1, 0, 0)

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
        self.assert_counts(proc, report, 1, 0, 0)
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
        self.assert_counts(proc, report, 0, 0, 0)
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
