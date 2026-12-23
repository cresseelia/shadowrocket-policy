import json
import re
import datetime
import hashlib
from urllib.error import HTTPError
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from generate import (TRAVELCUBE_EXCEPTIONS, TRAVELCUBE_GIF, TRAVELCUBE_THUMB,
                      add_adblock, build, curate_adblock, fetch, parse, write_outputs,
                      load_manifest, refresh_snapshots)


def source(name='test', policy='REJECT', use='routing', format='module', early=False):
    return {'name': name, 'policy': policy, 'use': use, 'format': format,
            'url': 'https://example.com/public.module', 'min_domains': 1, 'early': early}


class GenerationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / 'snapshots').mkdir()
        self.cache = self.root / 'snapshots/test.module'
        self.index = self.root / 'snapshots/verified.json'
        self.feature = dict(source(use='dns', early=True), fallback='snapshots/test.module',
                            retain_verified=True, fallback_max_days=7)
        self.cache.write_bytes(b'[Rule]\nDOMAIN,ads.example.com,REJECT\nDOMAIN,login.example.org,DIRECT\n')
        self.stamp = dict(recorded=(datetime.date.today() - datetime.timedelta(days=36)).isoformat(),
                          url=self.feature['url'], sha256=hashlib.sha256(self.cache.read_bytes()).hexdigest())
        self.index.write_text(json.dumps({'test': self.stamp}))

    def test_stale_feature_is_visible_and_does_not_freeze_routing(self):
        old = self.index.read_bytes()
        with patch('generate.download', side_effect=HTTPError('https://example.com', 403, '', {}, None)):
            cached = fetch(self.feature, self.root)
            with self.assertRaisesRegex(ValueError, '403'):
                fetch(source(), self.root)
        live = parse(source(), b'[Rule]\nDOMAIN,new.example.com,REJECT\nDOMAIN-SUFFIX,example.org,REJECT\n')
        result = build([cached, live], {'early': ['new.example.com', 'ads.example.com']})
        self.assertNotIn('example.org', result['native-reject.module'])
        report = json.loads(result['manifest.json'])['sources'][0]
        self.assertTrue(report['fallback_stale'])
        self.assertEqual(report['fallback_reason'], 'HTTP 403')
        self.assertEqual(report['fallback_recorded'], self.stamp['recorded'])
        refresh_snapshots(self.root, [cached, live])
        self.assertEqual(old, self.index.read_bytes())

    def test_reject_corrupt_misbound_or_future_snapshot(self):
        for field, value in [('sha256', 'bad'), ('url', 'https://different.example.com'),
                             ('recorded', (datetime.date.today() + datetime.timedelta(days=1)).isoformat())]:
            self.index.write_text(json.dumps({'test': {**self.stamp, field: value}}))
            with self.subTest(field=field), patch('generate.download', return_value=b'<html>error</html>'):
                with self.assertRaises(ValueError):
                    fetch(self.feature, self.root)

    def test_recovery_refreshes_only_domain_scopes(self):
        body = (b'[Rule]\nDOMAIN,updated.example.com,REJECT,extended-matching\n'
                b'DOMAIN-SUFFIX,login.example.org,DIRECT\n[Script]\nno-script-here\n')
        with patch('generate.download', return_value=body):
            recovered = fetch(self.feature, self.root)
        self.assertFalse(recovered.fallback)
        refresh_snapshots(self.root, [recovered])
        self.assertNotIn(b'no-script-here', self.cache.read_bytes())
        with patch('generate.download', side_effect=OSError('offline')):
            cached = fetch(self.feature, self.root)
        self.assertFalse(cached.fallback_stale)
        self.assertEqual(cached.domains, recovered.domains)
        self.assertEqual(cached.protected, recovered.protected)
        self.assertEqual(cached.snapshot_date, datetime.date.today().isoformat())

    def test_production_snapshots_match_approved_metadata(self):
        root = Path(__file__).resolve().parent
        sources, _ = load_manifest(root / 'sources.toml')
        with patch('generate.download', side_effect=OSError('offline')):
            for item in sources:
                if item.get('retain_verified'):
                    self.assertTrue(fetch(item, root).fallback)

    def adblock_fixture(self, status=None):
        if status is None:
            status = (r'^https?:\/\/ios\.chat\.openai\.com\/public-api\/mobile\/app_support_status '
                      'data-type=json data="{}" status-code=200\n')
        return ('#!name=Upstream\n#!author=Original Author\n#!url=https://example.com/original.module\n'
                '[Rule]\nDOMAIN,ads.example.com,REJECT,pre-matching\n'
                '[Map Local]\n' + status +
                '^https://example.com/ad data-type=json data="{}"\n'
                '[Script]\noriginal=type=http-response,pattern=^https://example.com/,script-path=https://example.com/a.js\n'
                '[MITM]\nhostname = example.com\n').encode()

    def test_adblock_preserves_features_and_attribution_while_restoring_status(self):
        config = {'url': 'https://example.com/adblock.module', 'min_lines': 1, 'min_rules': 1}
        body = self.adblock_fixture()
        result, metadata = curate_adblock(config, body)
        self.assertNotIn('app_support_status', result)
        self.assertIn('#!author=Original Author\n', result)
        self.assertNotIn('#!url=https://example.com/original.module', result)
        self.assertIn('generated/adblock.module\n', result)
        self.assertEqual(result[result.index('[Rule]'):],
                         body.decode()[body.decode().index('[Rule]'):].replace(
                             next(line for line in body.decode().splitlines(True) if 'app_support_status' in line), '', 1))
        self.assertEqual(metadata['removed_empty_chatgpt_status_rules'], 1)
        files = add_adblock(build([], {}), config, body)
        self.assertIn('adblock.module', json.loads(files['manifest.json'])['files'])

    def test_adblock_stops_if_the_status_rewrite_changes_semantics(self):
        config = {'url': 'https://example.com/adblock.module', 'min_lines': 1, 'min_rules': 1}
        status = ('^https://ios.chat.openai.com/public-api/mobile/app_support_status '
                  'data-type=json data="[]" status-code=200\n')
        with self.assertRaisesRegex(ValueError, 'status rewrite changed'):
            curate_adblock(config, self.adblock_fixture(status))
        fixed, metadata = curate_adblock(config, self.adblock_fixture(''))
        self.assertEqual(metadata['removed_empty_chatgpt_status_rules'], 0)
        self.assertIn('[Script]', fixed)

    def test_adblock_rejects_error_pages_and_truncated_modules(self):
        config = {'url': 'https://example.com/adblock.module', 'min_lines': 1, 'min_rules': 1}
        with self.assertRaises(ValueError):
            curate_adblock(config, b'<html>error</html>')
        with self.assertRaises(ValueError):
            curate_adblock(config, b'#!name=Unexpected\n[Rule]\nDOMAIN,ads.example.com,REJECT\n')

    def test_adblock_stops_if_status_regex_escaping_changes(self):
        config = {'url': 'https://example.com/adblock.module', 'min_lines': 1, 'min_rules': 1}
        body = self.adblock_fixture().replace(rb'ios\.chat', b'ios.chat')
        with self.assertRaisesRegex(ValueError, 'status rewrite changed'):
            curate_adblock(config, body)

    def test_travelcube_existing_exceptions_survive_both_image_rules(self):
        config = {'url': 'https://example.com/adblock.module', 'min_lines': 1, 'min_rules': 1}
        original_rules = [TRAVELCUBE_GIF, TRAVELCUBE_THUMB]
        body = self.adblock_fixture('\n'.join(original_rules) + '\n')
        result, metadata = curate_adblock(config, body)
        patterns = [re.compile(line.split(' ', 1)[0]) for line in result.splitlines()
                    if 'travelcube' in line]
        self.assertEqual(len(patterns), 2)
        self.assertEqual(metadata['repaired_travelcube_exception_rules'], 2)
        for prefix in TRAVELCUBE_EXCEPTIONS.split('|'):
            for ext in ('.gif', '.gif@100w_100h', '.jpg@100w_100h'):
                url = 'https://p0.meituan.net/travelcube/' + prefix + 'abcdef' + ext
                with self.subTest(prefix=prefix, ext=ext):
                    self.assertFalse(any(pattern.match(url) for pattern in patterns))
        # Other advertising images are still replaced; neighboring hosts and
        # resource buckets retain their previous treatment.
        self.assertTrue(patterns[0].match('https://p1.meituan.net/travelcube/deadbeef.gif'))
        self.assertTrue(patterns[1].match('https://p1.meituan.net/travelcube/deadbeef.jpg@100w_100h'))
        for url in ('https://p1.meituan.net/photos/deadbeef.gif',
                    'https://p1.meituan.net/travelcube/deadbeef.jpg',
                    'https://example.com/travelcube/deadbeef.gif'):
            self.assertFalse(any(pattern.match(url) for pattern in patterns))
        self.assertIn('DOMAIN,ads.example.com,REJECT,pre-matching', result)

    def test_travelcube_changed_rules_stop_publication(self):
        config = {'url': 'https://example.com/adblock.module', 'min_lines': 1, 'min_rules': 1}
        changed = TRAVELCUBE_THUMB.replace('100w_100h', '200w_200h')
        with self.assertRaisesRegex(ValueError, 'image rewrite changed'):
            curate_adblock(config, self.adblock_fixture(changed + '\n'))

    def test_domainset_leading_dot_and_tld_are_preserved(self):
        item = parse(source('cn', 'DIRECT', format='domainset'), b'# comment\n.cn\n.example.com\nexact.example.org\n')
        self.assertIn(('DOMAIN-SUFFIX', 'cn', ()), item.domains)
        self.assertIn(('DOMAIN-SUFFIX', 'example.com', ()), item.domains)
        self.assertIn(('DOMAIN', 'exact.example.org', ()), item.domains)

    def test_suffix_coverage_keeps_deep_names_and_domain_boundaries(self):
        item = parse(source(), b'[Rule]\nDOMAIN-SUFFIX,ads.example.com,REJECT\n')
        result = build([item], {'early': ['one.deep.ads.example.com']})
        self.assertIn('DOMAIN-SUFFIX,ads.example.com,REJECT,pre-matching', result['native-reject.module'])
        with self.assertRaises(ValueError):
            build([item], {'early': ['badads.example.com']})

    def test_parent_allow_scope_defers_child_reject_only(self):
        item = parse(source(), b'[Rule]\nDOMAIN,login.sdk.example.com,REJECT\n'
                     b'DOMAIN,ads.other.example.com,REJECT\n')
        result = build([item], {}, {'allow': {'suffix': ['sdk.example.com']}})
        self.assertNotIn('DOMAIN,login.sdk.example.com,REJECT', result['native-reject.module'])
        self.assertIn('DOMAIN,ads.other.example.com,REJECT,pre-matching', result['native-reject.module'])
        self.assertIn('DOMAIN,login.sdk.example.com', result['reject-deferred.list'])

    def test_keep_options_and_non_domain_routing(self):
        item = parse(source(), b'[Rule]\nDOMAIN,ad.example.com,REJECT,pre-matching\n'
                     b'IP-CIDR,192.0.2.0/24,REJECT,no-resolve\n'
                     b'URL-REGEX,^https://example.com/a,b,REJECT\n'
                     b'AND,((DOMAIN,example.com),(DST-PORT,443)),REJECT\n')
        result = build([item], {})
        self.assertIn('DOMAIN,ad.example.com,REJECT,pre-matching\n', result['native-reject.module'])
        self.assertIn('IP-CIDR,192.0.2.0/24,no-resolve\n', result['reject-deferred.list'])
        self.assertIn('URL-REGEX,^https://example.com/a,b\n', result['reject-deferred.list'])
        self.assertIn('AND,((DOMAIN,example.com),(DST-PORT,443))\n', result['reject-deferred.list'])
        self.assertNotIn('[Host]', result['native-reject.module'])

    def test_dns_only_module_cannot_change_connection_policy(self):
        direct = parse(source('direct', 'DIRECT'), b'[Rule]\nDOMAIN-SUFFIX,example.com,DIRECT\n')
        feature = parse(source('feature', use='dns'), b'[Rule]\nDOMAIN,deep.ad.example.com,REJECT\n'
                        b'DOMAIN,allow.example.com,DIRECT\n'
                        b'URL-REGEX,^https://example.com/ad,REJECT\n'
                        b'[Script]\nprivate-script=http-response,script-path=https://invalid.test/run.js\n')
        result = build([direct, feature], {})
        self.assertNotIn('deep.ad.example.com', result['native-reject.module'])
        self.assertNotIn('private-script', ''.join(result.values()))

    def test_native_module_preserves_recursive_suffix_and_uses_literal_policy(self):
        item = parse(source(), b'[Rule]\nDOMAIN-SUFFIX,ads.example.com,REJECT\n'
                     b'DOMAIN,deep.metrics.ads.example.com,REJECT,extended-matching\n')
        result = build([item], {})['native-reject.module']
        self.assertNotIn('[General]', result)
        self.assertIn('DOMAIN-SUFFIX,ads.example.com,REJECT,pre-matching\n', result)
        self.assertIn('DOMAIN,deep.metrics.ads.example.com,REJECT,extended-matching,pre-matching\n', result)
        self.assertNotIn('[Host]', result)
        self.assertNotIn('[Script]', result)

    def test_native_early_reject_does_not_override_feature_allow_exception(self):
        feature = parse(source(use='dns', early=True), b'[Rule]\nDOMAIN-SUFFIX,sdk.example.com,REJECT\n'
                        b'DOMAIN,login.sdk.example.com,DIRECT\n'
                        b'DOMAIN,other.ads.example.com,REJECT\n')
        result = build([feature], {})
        self.assertNotIn('DOMAIN-SUFFIX,sdk.example.com,REJECT', result['native-reject.module'])
        self.assertIn('DOMAIN,other.ads.example.com,REJECT,pre-matching', result['native-reject.module'])
        report = json.loads(result['manifest.json'])
        self.assertEqual(len(report['native_deferred_rules']), 1)
        self.assertEqual(report['native_protected_scopes'], 1)

    def test_manual_exception_is_exact_and_does_not_whitelist_neighbors(self):
        item = parse(source(), b'[Rule]\nDOMAIN,normal.example.com,REJECT\n'
                     b'DOMAIN,ads.example.com,REJECT\n')
        result = build([item], {}, {'allow': {'exact': ['normal.example.com']}})
        self.assertNotIn('DOMAIN,normal.example.com,REJECT', result['native-reject.module'])
        self.assertIn('DOMAIN,ads.example.com,REJECT,pre-matching', result['native-reject.module'])
        # The early gate is deferred; this does not silently change legacy routing.
        self.assertIn('DOMAIN,normal.example.com\n', result['reject-deferred.list'])

    def test_early_normal_control_blocks_a_bad_release(self):
        item = parse(source(), b'[Rule]\nDOMAIN-SUFFIX,example.com,REJECT\n')
        with self.assertRaisesRegex(ValueError, 'normal control'):
            build([item], {'early_unbound': ['normal.example.com']})

    def test_reject_mixed_routing_policy_and_unknown_options(self):
        for text in (b'[Rule]\nDOMAIN,a.example.com,REJECT\nDOMAIN,ok.example.com,DIRECT\n',
                     b'[Rule]\nDOMAIN,a.example.com,REJECT,unknown-condition\n',
                     b'[Rule]\nUNKNOWN,a,REJECT\nDOMAIN,a.example.com,REJECT\n'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse(source(), text)

    def test_short_or_html_upstream_is_not_a_valid_update(self):
        with self.assertRaises(ValueError):
            parse(source(), b'<html>Access denied</html>')
        with self.assertRaises(ValueError):
            parse(source(), b'[Rule]\n')

    def test_failed_check_leaves_previous_artifact(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / 'native-reject.module'
            target.write_text('previous valid generation')
            with self.assertRaises(ValueError):
                write_outputs(Path(temporary), build([], {'early': ['required.example.com']}))
            self.assertEqual(target.read_text(), 'previous valid generation')

    def test_cache_is_explicit_and_expires(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'snapshot.module').write_bytes(b'[Rule]\nDOMAIN,ad.example.com,REJECT\n')
            config = {**source(use='dns'), 'fallback': 'snapshot.module',
                      'fallback_recorded': datetime.date.today().isoformat(), 'fallback_max_days': 7}
            with patch('generate.urlopen', side_effect=OSError('unavailable')):
                item = fetch(config, root)
                self.assertTrue(item.fallback)
                self.assertTrue(json.loads(build([item], {})['manifest.json'])['sources'][0]['fallback'])
                config['fallback_recorded'] = (datetime.date.today() - datetime.timedelta(days=8)).isoformat()
                with self.assertRaisesRegex(ValueError, 'expired'):
                    fetch(config, root)

    def test_deterministic_deduplication_and_manifest_hashes(self):
        item = parse(source(), b'[Rule]\nDOMAIN,a.example.com,REJECT\nDOMAIN,a.example.com,REJECT\n')
        result = build([item, item], {})
        self.assertEqual(result['native-reject.module'].count('DOMAIN,a.example.com,REJECT,pre-matching\n'), 1)
        self.assertEqual(result, build([item, item], {}))
        manifest = json.loads(result['manifest.json'])
        self.assertEqual(manifest['native_early_reject_rules'], 1)


if __name__ == '__main__':
    unittest.main()
