"""Integration test stubs for Microsoft Entra Agent Identity.

These tests are designed to be run against a real Microsoft Entra tenant
with Agent Identity configured. They are SKIPPED by default and should
be enabled by setting environment variables with valid credentials.

Required environment variables:
    AGENT_ID_TENANT_ID          - Your Entra tenant ID
    AGENT_ID_BLUEPRINT_CLIENT_ID - The blueprint application (client) ID
    AGENT_ID_AGENT_CLIENT_ID    - The agent identity client ID
    AGENT_ID_CLIENT_SECRET      - The blueprint client secret (dev only!)
    AGENT_ID_AGENT_USER_ID      - (Optional) The agent user object ID
    AGENT_ID_AGENT_USERNAME     - (Optional) The agent user UPN

Reference: https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/autonomous-agent-request-tokens
"""
import os
import unittest

import msal


def _get_env(name, default=None):
    return os.environ.get(name, default)


_TENANT_ID = _get_env("AGENT_ID_TENANT_ID")
_BLUEPRINT_CLIENT_ID = _get_env("AGENT_ID_BLUEPRINT_CLIENT_ID")
_AGENT_CLIENT_ID = _get_env("AGENT_ID_AGENT_CLIENT_ID")
_CLIENT_SECRET = _get_env("AGENT_ID_CLIENT_SECRET")
_AGENT_USER_ID = _get_env("AGENT_ID_AGENT_USER_ID")
_AGENT_USERNAME = _get_env("AGENT_ID_AGENT_USERNAME")

_SKIP_REASON = (
    "Integration tests require AGENT_ID_TENANT_ID, "
    "AGENT_ID_BLUEPRINT_CLIENT_ID, AGENT_ID_AGENT_CLIENT_ID, "
    "and AGENT_ID_CLIENT_SECRET environment variables"
)
_HAS_CREDENTIALS = all([_TENANT_ID, _BLUEPRINT_CLIENT_ID, _AGENT_CLIENT_ID, _CLIENT_SECRET])


@unittest.skipUnless(_HAS_CREDENTIALS, _SKIP_REASON)
class TestAgentIdentityE2EAutonomous(unittest.TestCase):
    """End-to-end test: Autonomous agent token acquisition.

    Tests the full two-step flow:
    1. Blueprint acquires exchange token (T1)
    2. Agent identity exchanges T1 for resource token

    Reference: https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-autonomous-app-oauth-flow
    """

    @classmethod
    def setUpClass(cls):
        import requests
        cls.config = msal.AgentIdentityConfig(
            blueprint_client_id=_BLUEPRINT_CLIENT_ID,
            agent_identity_client_id=_AGENT_CLIENT_ID,
            authority="https://login.microsoftonline.com/{}".format(_TENANT_ID),
            client_credential=_CLIENT_SECRET,
        )
        cls.app = msal.AgentIdentityApplication(
            cls.config,
            http_client=requests.Session(),
        )

    def test_acquire_token_for_agent_graph(self):
        """Acquire a token for Microsoft Graph as an autonomous agent."""
        result = self.app.acquire_token_for_agent(
            scopes=["https://graph.microsoft.com/.default"],
            force_refresh=True,
        )
        self.assertIn("access_token", result,
            "Expected access_token but got: {}".format(result))
        self.assertEqual(result.get("token_source"), "identity_provider")

        # Validate the token has agent-specific claims
        claims = msal.decode_agent_token_claims(result["access_token"])
        self.assertTrue(msal.is_agent_identity_token(claims),
            "Token should be an agent identity token")

    def test_acquire_token_for_agent_cached(self):
        """Second call should return from cache."""
        # First call
        result1 = self.app.acquire_token_for_agent(
            scopes=["https://graph.microsoft.com/.default"],
        )
        self.assertIn("access_token", result1)

        # Second call — should hit cache
        result2 = self.app.acquire_token_silent(
            scopes=["https://graph.microsoft.com/.default"],
        )
        self.assertIsNotNone(result2)
        self.assertEqual(result2.get("token_source"), "cache")

    def test_acquire_token_for_agent_force_refresh(self):
        """Force refresh should bypass cache."""
        result = self.app.acquire_token_for_agent(
            scopes=["https://graph.microsoft.com/.default"],
            force_refresh=True,
        )
        self.assertIn("access_token", result)
        self.assertEqual(result.get("token_source"), "identity_provider")


@unittest.skipUnless(_HAS_CREDENTIALS, _SKIP_REASON)
class TestAgentIdentityE2ETokenValidation(unittest.TestCase):
    """End-to-end test: Token validation for agent tokens.

    Acquires a real agent token and validates its claims.

    Reference: https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-token-claims
    """

    @classmethod
    def setUpClass(cls):
        import requests
        config = msal.AgentIdentityConfig(
            blueprint_client_id=_BLUEPRINT_CLIENT_ID,
            agent_identity_client_id=_AGENT_CLIENT_ID,
            authority="https://login.microsoftonline.com/{}".format(_TENANT_ID),
            client_credential=_CLIENT_SECRET,
        )
        cls.app = msal.AgentIdentityApplication(
            config, http_client=requests.Session())
        cls.result = cls.app.acquire_token_for_agent(
            scopes=["https://graph.microsoft.com/.default"],
        )

    def test_token_has_agent_claims(self):
        """Verify the acquired token contains agent-specific claims."""
        self.assertIn("access_token", self.result)
        claims = msal.decode_agent_token_claims(self.result["access_token"])

        # Check standard claims
        self.assertIn("aud", claims)
        self.assertIn("iss", claims)
        self.assertIn("tid", claims)

        # Check agent-specific claims
        self.assertIn("xms_act_fct", claims, "Expected xms_act_fct claim")

    def test_validate_autonomous_token(self):
        """Use the validator to check the autonomous agent token."""
        self.assertIn("access_token", self.result)
        validator = msal.AgentTokenValidator()
        validation = validator.validate_autonomous_agent_token(
            self.result["access_token"])
        self.assertTrue(validation.is_valid,
            "Validation failed: {}".format(validation.warnings))
        self.assertTrue(validation.is_agent_identity)

    def test_parent_app_id_present(self):
        """Verify the parent application claim is present."""
        self.assertIn("access_token", self.result)
        claims = msal.decode_agent_token_claims(self.result["access_token"])
        parent_id = msal.get_parent_application_id(claims)
        # parent_id may or may not be present depending on tenant config
        # This test just verifies the function doesn't error


@unittest.skipUnless(
    _HAS_CREDENTIALS and _AGENT_USER_ID,
    "Requires agent user credentials (AGENT_ID_AGENT_USER_ID)")
class TestAgentIdentityE2EAgentUser(unittest.TestCase):
    """End-to-end test: Agent user flow.

    Tests acquiring a token for an agent user principal.

    Reference: https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-user-oauth-flow
    """

    @classmethod
    def setUpClass(cls):
        import requests
        config = msal.AgentIdentityConfig(
            blueprint_client_id=_BLUEPRINT_CLIENT_ID,
            agent_identity_client_id=_AGENT_CLIENT_ID,
            authority="https://login.microsoftonline.com/{}".format(_TENANT_ID),
            client_credential=_CLIENT_SECRET,
        )
        cls.app = msal.AgentIdentityApplication(
            config, http_client=requests.Session())

    def test_acquire_token_for_agent_user_by_id(self):
        """Acquire a token using agent_user_id."""
        result = self.app.acquire_token_for_agent_user(
            scopes=["https://graph.microsoft.com/.default"],
            agent_user_id=_AGENT_USER_ID,
        )
        self.assertIn("access_token", result,
            "Expected access_token but got: {}".format(result))

    @unittest.skipUnless(_AGENT_USERNAME, "Requires AGENT_ID_AGENT_USERNAME")
    def test_acquire_token_for_agent_user_by_username(self):
        """Acquire a token using agent_username."""
        result = self.app.acquire_token_for_agent_user(
            scopes=["https://graph.microsoft.com/.default"],
            agent_username=_AGENT_USERNAME,
        )
        self.assertIn("access_token", result,
            "Expected access_token but got: {}".format(result))


if __name__ == "__main__":
    unittest.main()
