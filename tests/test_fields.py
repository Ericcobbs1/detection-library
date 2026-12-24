"""Verify the portable contract and exact column names for the shipped adapters."""
import re
import unittest

from tools.library import SOURCES, connector_queries, required_fields, rules


def adapter_inputs(text, language):
    """Collect base-column tokens from the supported projection stages only."""
    assigned, inputs = set(), set()
    words = set("filter where extend alter mv expand and or in null true false coalesce "
                "json_extract_scalar tostring tolower parse_json tobool isnotnull isnotempty "
                "isempty hash_sha256 strcat".split())
    for line in text.splitlines()[2:]:
        if line.startswith(("| comp ", "| summarize ", "| extend period =")):
            break
        clean = re.sub(r'"[^"]*"', '""', line)
        targets = set()
        if line.startswith(("| extend ", "| alter ", "| mv-expand ")):
            targets = set(re.findall(r"\b([a-zA-Z_]\w*)\s*=(?!=)", clean))
        # Properties beneath dynamic fields are explicitly documented separately.
        fields = set(re.findall(r"(?<![.\w])[a-zA-Z_]\w*", clean))
        inputs |= fields - assigned - targets - words
        assigned.update(targets)
    return inputs, assigned


class FieldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = {r['id']: r for r in rules()}

    def test_portable_fields(self):
        for rid, rule in self.rules.items():
            with self.subTest(rid=rid):
                expected = set(required_fields(rule["logic"]))
                for lang, time_field in [('sentinel', 'TimeGenerated'), ('xsiam', '_time')]:
                    query = rule['queries'][lang]
                    actual = set(re.findall(r'\b\w+\b', query)) & set(SOURCES['normalized']['fields'])
                    self.assertEqual(expected, actual)
                    self.assertIn(time_field, query)
        with self.assertRaises(ValueError):
            required_fields(dict(group_by=['tenant_id'], where={'absent_column': 'anything'}))

    def test_connector_fields(self):
        for rid, rule in self.rules.items():
            for lang, spec in rule.get('connector_queries', {}).items():
                with self.subTest(rule=rid, lang=lang):
                    schema = SOURCES[lang][spec['source']]
                    known = set(schema['fields']) | set(schema.get('conditional', []))
                    raw, aliases = adapter_inputs(spec['query'], lang)
                    self.assertFalse(raw - known, raw - known)
                    required = set(rule['logic']['group_by']) | {rule['logic']['distinct_by']}
                    self.assertTrue(required <= aliases)
                    self.assertTrue(spec['query'].endswith(''.join(
                        rule['queries'][lang].splitlines(keepends=True)[3:])))
                    self.assertIn(spec['source'], spec['query'])
                    self.assertIn('TimeGenerated' if lang == 'sentinel' else '_time', spec['query'])

    def test_tenant_and_identifier_choices(self):
        for rid in ('AI-007', 'AI-008'):
            pair = self.rules[rid]['connector_queries']
            self.assertIn('event_uid = AwsEventId', pair['sentinel']['query'])
            self.assertIn('event_uid = eventID', pair['xsiam']['query'])
            self.assertIn('tenant_id = recipientAccountId', pair['xsiam']['query'])
            wrong = pair['xsiam']['query'].replace('eventID', 'eventId')
            fields, _ = adapter_inputs(wrong, 'xsiam')
            self.assertEqual(fields - set(SOURCES['xsiam']['amazon_aws_raw']['fields']), {'eventId'})
        for rid in ('AI-011', 'AI-019'):
            q = self.rules[rid]['connector_queries']['sentinel']['query']
            self.assertIn('tenant_id = OrganizationId', q)
            self.assertNotIn('TenantId', q)
            self.assertIn('ActorUserId', q)
            self.assertIn('LLMEventData.AccessedResources', q)
        self.assertNotIn('connector_queries', self.rules['AI-018'])
        promotion = self.rules['AI-015']['connector_queries']['sentinel']['query']
        self.assertIn('tolower(user_email)', promotion)
        self.assertNotIn('target_id = user_id', promotion)
        self.assertNotIn('user_email', promotion.split('| summarize')[-1])

    def test_drift_fails_closed(self):
        r = self.rules['AI-007']
        changed = r['logic'] | {'where': r['logic']['where'] | {'outcome': 'failed'}}
        with self.assertRaises(ValueError):
            connector_queries(r | {'logic': changed}, r['queries'])
