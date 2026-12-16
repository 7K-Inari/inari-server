"""Contract tests for run-owned fuzz-tenant plan-limit setup."""

import io
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch


class FakeResponse:
    def __init__(self, payload=None, status=200) -> None:
        self.status = status
        self.body = io.BytesIO(json.dumps(payload).encode() if payload is not None else b"")

    def __enter__(self):
        return self

    def __exit__(self, *_args) -> None:
        self.body.close()

    def read(self) -> bytes:
        return self.body.read()


@patch.dict(
    os.environ,
    {
        "E2E_BASE_DOMAIN": "inari.example.test",
        "E2E_FUZZ_ORG": "e2e-run-fuzz",
        "E2E_KC_URL": "https://auth.example.test",
        "SEED_KC_ADMIN_CLIENT_SECRET": "admin-secret",
    },
    clear=True,
)
class EnsurePlanLimitsContract(unittest.TestCase):
    def responses(self, organization):
        return [
            FakeResponse({"access_token": "admin-token"}),
            FakeResponse([{"id": "other", "alias": "other"}, {"id": "kc-1", "alias": "e2e-run-fuzz"}]),
            FakeResponse(organization),
            FakeResponse(),
        ]

    def membership_responses(self):
        return [
            FakeResponse([{"id": "user-1", "username": "dev-admin"}]),
            FakeResponse(),
        ]

    @patch("scripts.e2e.fuzz.ensure_plan_limits.urlopen")
    def test_missing_plan_adds_only_unlimited_attribute(self, mocked) -> None:
        from scripts.e2e.fuzz import ensure_plan_limits

        mocked.side_effect = self.responses(
            {"id": "kc-1", "name": "e2e-run-fuzz", "attributes": {"unrelated": ["keep"]}}
        ) + self.membership_responses()
        try:
            outcome = ensure_plan_limits.ensure_plan_limits()
        except RuntimeError as error:
            self.fail(f"admin organization lookup was not used: {error}")
        self.assertEqual(outcome, "created")
        requests = [call.args[0] for call in mocked.call_args_list]
        self.assertEqual([request.get_method() for request in requests], ["POST", "GET", "GET", "PUT", "GET", "POST"])
        self.assertIn("search=e2e-run-fuzz", requests[1].full_url)
        token = requests[0]
        self.assertEqual(token.data, b"grant_type=client_credentials&client_id=inari-platform-admin&client_secret=admin-secret")
        put = requests[3]
        body = json.loads(put.data)
        self.assertEqual(body["id"], "kc-1")
        self.assertEqual(body["attributes"]["unrelated"], ["keep"])
        self.assertEqual(body["attributes"]["inari.plan.limits.v1"], ['{"allFeatures":true}'])
        self.assertEqual(put.headers["Authorization"], "Bearer admin-token")
        self.assertEqual(json.loads(requests[-1].data), "user-1")

    @patch("scripts.e2e.fuzz.ensure_plan_limits.urlopen")
    def test_existing_plan_is_authoritative(self, mocked) -> None:
        from scripts.e2e.fuzz import ensure_plan_limits

        mocked.side_effect = self.responses(
            {"id": "kc-1", "attributes": {"inari.plan.limits.v1": ['{"maxClusters":0}']}}
        )[:3] + self.membership_responses()
        self.assertEqual(ensure_plan_limits.ensure_plan_limits(), "existing")
        self.assertEqual(mocked.call_count, 5)
        self.assertNotIn("PUT", [call.args[0].get_method() for call in mocked.call_args_list])

    def test_runner_invokes_plan_limit_setup(self) -> None:
        runner = Path(__file__).with_name("run.sh").read_text()
        self.assertIn('ensure_plan_limits.py', runner)


if __name__ == "__main__":
    unittest.main()
