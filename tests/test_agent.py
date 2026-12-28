import unittest
from unittest.mock import patch
from agent import inspect,llm_review
class Tests(unittest.TestCase):
    def test_broad(self):
        xml='<response><rules><entry name="r"><source><member>any</member></source><destination><member>any</member></destination><application><member>any</member></application><action>allow</action></entry></rules></response>'
        self.assertEqual(inspect(xml)[0]["rule"],"r")
    def test_empty(self): self.assertEqual(inspect("<response/>"),[])
    def test_external_disabled(self):
        with patch.dict("os.environ",{},clear=True):
            with self.assertRaises(RuntimeError): llm_review([{"severity":"high","reason":"test"}])
    def test_empty_review(self):
        with patch.dict("os.environ",{"ALLOW_EXTERNAL_LLM":"yes"}):
            self.assertIn("No broad",llm_review([]))
if __name__=="__main__": unittest.main()
