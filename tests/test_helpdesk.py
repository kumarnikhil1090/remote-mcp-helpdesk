import unittest

from helpdesk_logic import (
    classify_category,
    determine_priority,
    determine_resolution_time,
    triage_ticket,
)


class TestHelpDeskLogic(unittest.TestCase):
    def test_classify_category_security(self) -> None:
        result = classify_category(
            title="Suspicious phishing email received",
            description="User clicked a link and suspects malware.",
        )
        self.assertEqual(result["category"], "Security")
        self.assertEqual(result["routing_queue"], "SecOps")
        self.assertEqual(result["confidence"], "high")
        self.assertIn("phishing", result["matched_keywords"])

    def test_classify_category_access_and_fallback(self) -> None:
        access = classify_category(title="Locked out of Okta SSO account")
        self.assertEqual(access["category"], "Access & Identity")
        self.assertEqual(access["routing_queue"], "IAM Team")

        fallback = classify_category(title="Need help relocating desk next week")
        self.assertEqual(fallback["category"], "General IT Support")
        self.assertEqual(fallback["confidence"], "low")

    def test_determine_priority_levels_and_vip(self) -> None:
        p1 = determine_priority(
            title="Production down - API returning 503",
            affected_users=120,
        )
        self.assertEqual(p1["priority"], "P1")
        self.assertEqual(p1["label"], "Critical")

        p2_vip = determine_priority(
            title="Printer error on 3rd floor",
            affected_users=1,
            is_vip=True,
        )
        self.assertEqual(p2_vip["priority"], "P2")
        self.assertIn("VIP escalation", p2_vip["reason"])

        p4 = determine_priority(title="How to set an out-of-office message?")
        self.assertEqual(p4["priority"], "P4")
        self.assertEqual(p4["label"], "Low")

    def test_determine_resolution_time_and_validation(self) -> None:
        p1_res = determine_resolution_time(
            priority="Critical",
            category="Cloud & Infrastructure",
            complexity="high",
        )
        self.assertEqual(p1_res["priority"], "P1")
        self.assertEqual(p1_res["first_response_minutes"], 15)
        self.assertTrue(p1_res["escalation_required"])

        p3_res = determine_resolution_time(
            priority="P3",
            category="Access & Identity",
            complexity="low",
        )
        self.assertEqual(p3_res["priority"], "P3")
        self.assertTrue(p3_res["within_sla"])
        self.assertFalse(p3_res["escalation_required"])

        with self.assertRaises(ValueError):
            determine_resolution_time(priority="P9")

        with self.assertRaises(ValueError):
            determine_resolution_time(priority="P2", complexity="extreme")

    def test_triage_ticket_end_to_end(self) -> None:
        result = triage_ticket(
            title="VPN down for engineering team",
            description="Multiple engineers cannot connect to the corporate VPN.",
            affected_users=25,
            complexity="medium",
        )
        self.assertEqual(result["classification"]["category"], "Network & Connectivity")
        self.assertEqual(result["priority"]["priority"], "P2")
        self.assertEqual(result["resolution"]["priority"], "P2")
        self.assertEqual(result["resolution"]["sla_target_hours"], 8.0)


if __name__ == "__main__":
    unittest.main()
