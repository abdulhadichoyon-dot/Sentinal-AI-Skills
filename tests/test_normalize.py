import unittest
from sentinel_core.normalize import redact_text, stable_fingerprint, normalize_gitleaks, normalize_semgrep
from sentinel_core.validate import validate_findings

class NormalizeTests(unittest.TestCase):
    def test_redacts_key_value(self):
        self.assertNotIn('supersecret', redact_text('api_key=supersecret'))
    def test_stable_fingerprint(self):
        self.assertEqual(stable_fingerprint('a','b','c','d',1,'x'), stable_fingerprint('a','b','c','d',1,'x'))
    def test_gitleaks_never_returns_secret(self):
        rows=[{'RuleID':'aws-key','Secret':'EXAMPLESECRET123','File':'app.env','StartLine':2}]
        result=normalize_gitleaks(rows,'demo','abc123')
        self.assertEqual(len(result),1)
        self.assertNotIn('EXAMPLESECRET123',str(result))
        self.assertEqual(result[0]['status'],'candidate')
        self.assertEqual(validate_findings(result), [])
    def test_semgrep_candidate_has_no_severity(self):
        result=normalize_semgrep({'results':[{'check_id':'xss','path':'a.py','start':{'line':4},'extra':{'message':'Check output'}}]},'demo','abc')
        self.assertEqual(result[0]['status'],'candidate')
        self.assertEqual(validate_findings(result), [])
        self.assertNotIn('severity',result[0])
    def test_candidate_does_not_accept_severity(self):
        rec={'id':'x','fingerprint':'a'*64,'title':'X','status':'candidate','severity':'high','confidence':'low','asset_id':'a','source_ref':'r','evidence':[],'created_at':'x'}
        self.assertTrue(any('severity' in e for e in validate_findings([rec])))

if __name__=='__main__': unittest.main()
