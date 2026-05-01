"""Unit tests for Microsoft Entra Agent Identity support in MSAL Python.

Tests cover:
- AgentIdentityConfig validation
- AgentIdentityApplication construction
- Token acquisition flows (autonomous, OBO, agent user)
- Token cache behavior (hit/miss/expiry)
- Token validation (autonomous, OBO, agent user tokens)
- Error handling
- Blueprint token management
"""
import base64
import json
import time
import unittest
from unittest.mock import MagicMock, patch, PropertyMock

import msal
from msal.agent_identity import (
    AgentIdentityApplication,
    AgentIdentityConfig,
    AgentIdentityError,
    AgentBlueprintError,
    AgentTokenExchangeError,
    AgentIdentityConfigError,
    AGENT_TOKEN_EXCHANGE_SCOPE,
)
from msal.agent_token_validation import (
    AgentTokenValidator,
    decode_agent_token_claims,
    parse_facet_claim,
    is_agent_identity_token,
    is_agent_user_token,
    get_parent_application_id,
    get_identity_relationship,
    FACET_AGENT_IDENTITY,
    FACET_AGENT_ID_USER,
    IDREL_SERVICE_PRINCIPAL,
    IDREL_MEMBER_USER,
)
from msal.token_cache import TokenCache


def _make_jwt(payload: dict, header: dict = None) -> str:
    """Create a mock JWT (unsigned) from a claims payload."""
    header = header or {"alg": "RS256", "typ": "JWT"}
    h = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
    p = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    s = base64.urlsafe_b64encode(b"fake-signature").rstrip(b"=").decode()
    return "{}.{}.{}".format(h, p, s)


def _make_autonomous_agent_token(
    aud="https://graph.microsoft.com",
    azp="aaaaaaaa-1111-2222-3333-444444444444",
    oid="bbbbbbbb-1111-2222-3333-444444444444",
    tid="00000001-0000-0ff1-ce00-000000000000",
    exp=None,
):
    """Create a mock autonomous agent token with expected claims."""
    exp = exp or int(time.time()) + 3600
    return _make_jwt({
        "aud": aud,
        "iss": "https://sts.windows.net/{}/".format(tid),
        "iat": int(time.time()),
        "nbf": int(time.time()),
        "exp": exp,
        "azp": azp,
        "idtyp": "app",
        "oid": oid,
        "sub": "cccccccc-1111-2222-3333-444444444444",
        "tid": tid,
        "xms_act_fct": "3 9 11",
        "xms_sub_fct": "9 3 11",
        "xms_tnt_fct": "3 9",
        "xms_idrel": "7 10",
        "xms_par_app_azp": "30cf4c22-9985-4ef7-8756-91cc888176bd",
    })


def _make_obo_agent_token(
    aud="https://graph.microsoft.com",
    scp="User.Read Calendars.Read",
):
    """Create a mock agent OBO token with expected claims."""
    return _make_jwt({
        "aud": aud,
        "iss": "https://sts.windows.net/tenant-id/",
        "exp": int(time.time()) + 3600,
        "azp": "agent-identity-id",
        "idtyp": "user",
        "oid": "user-object-id",
        "tid": "tenant-id",
        "scp": scp,
        "xms_act_fct": "3 9 11",
        "xms_tnt_fct": "3 9",
        "xms_idrel": "1",
        "xms_par_app_azp": "blueprint-id",
    })


def _make_agent_user_token():
    """Create a mock agent user token with expected claims."""
    return _make_jwt({
        "aud": "https://graph.microsoft.com",
        "iss": "https://sts.windows.net/tenant-id/",
        "exp": int(time.time()) + 3600,
        "azp": "agent-identity-id",
        "idtyp": "user",
        "oid": "agent-user-object-id",
        "tid": "tenant-id",
        "scp": "User.Read Mail.Send",
        "xms_act_fct": "3 9 11",
        "xms_sub_fct": "9 3 13",
        "xms_tnt_fct": "3 9",
        "xms_idrel": "1",
        "xms_par_app_azp": "blueprint-id",
    })


# ============================================================================
# AgentIdentityConfig Tests
# ============================================================================

class TestAgentIdentityConfig(unittest.TestCase):
    """Tests for AgentIdentityConfig validation."""

    def test_valid_config(self):
        config = AgentIdentityConfig(
            blueprint_client_id="blueprint-id",
            agent_identity_client_id="agent-id",
            authority="https://login.microsoftonline.com/tenant-id",
            client_credential="my-secret",
        )
        self.assertEqual(config.blueprint_client_id, "blueprint-id")
        self.assertEqual(config.agent_identity_client_id, "agent-id")
        self.assertEqual(config.credential_type, AgentIdentityConfig.CREDENTIAL_TYPE_SECRET)

    def test_missing_blueprint_client_id(self):
        with self.assertRaises(AgentIdentityConfigError) as ctx:
            AgentIdentityConfig(
                blueprint_client_id="",
                agent_identity_client_id="agent-id",
            )
        self.assertIn("blueprint_client_id", str(ctx.exception))

    def test_missing_agent_identity_client_id(self):
        with self.assertRaises(AgentIdentityConfigError) as ctx:
            AgentIdentityConfig(
                blueprint_client_id="blueprint-id",
                agent_identity_client_id="",
            )
        self.assertIn("agent_identity_client_id", str(ctx.exception))

    def test_default_authority(self):
        config = AgentIdentityConfig(
            blueprint_client_id="blueprint-id",
            agent_identity_client_id="agent-id",
        )
        self.assertIn("login.microsoftonline.com", config.authority)
        self.assertIn("common", config.authority)

    def test_certificate_credential_type(self):
        config = AgentIdentityConfig(
            blueprint_client_id="blueprint-id",
            agent_identity_client_id="agent-id",
            credential_type=AgentIdentityConfig.CREDENTIAL_TYPE_CERTIFICATE,
        )
        self.assertEqual(config.credential_type, AgentIdentityConfig.CREDENTIAL_TYPE_CERTIFICATE)

    def test_managed_identity_credential_type(self):
        config = AgentIdentityConfig(
            blueprint_client_id="blueprint-id",
            agent_identity_client_id="agent-id",
            credential_type=AgentIdentityConfig.CREDENTIAL_TYPE_MANAGED_IDENTITY,
        )
        self.assertEqual(config.credential_type, AgentIdentityConfig.CREDENTIAL_TYPE_MANAGED_IDENTITY)


# ============================================================================
# Token Validation Tests
# ============================================================================

class TestParseFacteClaim(unittest.TestCase):
    """Tests for facet claim parsing."""

    def test_parse_empty(self):
        self.assertEqual(parse_facet_claim(""), set())
        self.assertEqual(parse_facet_claim(None), set())

    def test_parse_single_value(self):
        self.assertEqual(parse_facet_claim("11"), {"11"})

    def test_parse_multiple_values(self):
        result = parse_facet_claim("3 9 11")
        self.assertEqual(result, {"3", "9", "11"})

    def test_parse_with_extra_spaces(self):
        result = parse_facet_claim("  3  9  11  ")
        self.assertIn("3", result)
        self.assertIn("9", result)
        self.assertIn("11", result)


class TestDecodeAgentTokenClaims(unittest.TestCase):
    """Tests for JWT claim decoding."""

    def test_decode_valid_jwt(self):
        token = _make_autonomous_agent_token()
        claims = decode_agent_token_claims(token)
        self.assertEqual(claims["idtyp"], "app")
        self.assertEqual(claims["xms_act_fct"], "3 9 11")

    def test_decode_invalid_jwt(self):
        claims = decode_agent_token_claims("not-a-jwt")
        self.assertEqual(claims, {})

    def test_decode_empty_string(self):
        claims = decode_agent_token_claims("")
        self.assertEqual(claims, {})


class TestIsAgentIdentityToken(unittest.TestCase):
    """Tests for agent identity token detection."""

    def test_autonomous_agent_token(self):
        claims = {
            "xms_act_fct": "3 9 11",
            "xms_sub_fct": "9 3 11",
        }
        self.assertTrue(is_agent_identity_token(claims))

    def test_regular_app_token(self):
        claims = {"idtyp": "app"}
        self.assertFalse(is_agent_identity_token(claims))

    def test_agent_user_token(self):
        claims = {
            "xms_act_fct": "3 9 11",
            "xms_sub_fct": "9 3 13",
        }
        self.assertTrue(is_agent_identity_token(claims))  # Actor is still agent identity
        self.assertTrue(is_agent_user_token(claims))


class TestIsAgentUserToken(unittest.TestCase):
    """Tests for agent user token detection."""

    def test_agent_user_token(self):
        claims = {"xms_sub_fct": "9 3 13"}
        self.assertTrue(is_agent_user_token(claims))

    def test_autonomous_agent_not_user(self):
        claims = {"xms_sub_fct": "9 3 11"}
        self.assertFalse(is_agent_user_token(claims))

    def test_no_sub_fct(self):
        claims = {}
        self.assertFalse(is_agent_user_token(claims))


class TestGetParentApplicationId(unittest.TestCase):
    """Tests for parent application extraction."""

    def test_with_parent(self):
        claims = {"xms_par_app_azp": "30cf4c22-9985-4ef7-8756-91cc888176bd"}
        self.assertEqual(
            get_parent_application_id(claims),
            "30cf4c22-9985-4ef7-8756-91cc888176bd")

    def test_without_parent(self):
        claims = {}
        self.assertIsNone(get_parent_application_id(claims))


class TestGetIdentityRelationship(unittest.TestCase):
    """Tests for identity relationship extraction."""

    def test_service_principal(self):
        result = get_identity_relationship({"xms_idrel": "7 10"})
        self.assertIn("7", result)

    def test_member_user(self):
        result = get_identity_relationship({"xms_idrel": "1"})
        self.assertIn("1", result)

    def test_empty(self):
        result = get_identity_relationship({})
        self.assertEqual(result, set())


# ============================================================================
# AgentTokenValidator Tests
# ============================================================================

class TestAgentTokenValidatorAutonomous(unittest.TestCase):
    """Tests for autonomous agent token validation."""

    def setUp(self):
        self.validator = AgentTokenValidator()

    def test_valid_autonomous_token(self):
        token = _make_autonomous_agent_token()
        result = self.validator.validate_autonomous_agent_token(token)
        self.assertTrue(result.is_valid)
        self.assertTrue(result.is_agent_identity)
        self.assertFalse(result.is_agent_user)
        self.assertIn(FACET_AGENT_IDENTITY, result.actor_facets)
        self.assertIn(FACET_AGENT_IDENTITY, result.subject_facets)
        self.assertEqual(len(result.warnings), 0)

    def test_missing_act_fct(self):
        token = _make_jwt({
            "idtyp": "app",
            "xms_sub_fct": "9 3 11",
            "xms_idrel": "7",
            "exp": int(time.time()) + 3600,
        })
        result = self.validator.validate_autonomous_agent_token(token)
        self.assertFalse(result.is_valid)
        self.assertTrue(any("xms_act_fct" in w for w in result.warnings))

    def test_wrong_idtyp(self):
        token = _make_jwt({
            "idtyp": "user",
            "xms_act_fct": "3 9 11",
            "xms_sub_fct": "9 3 11",
            "xms_idrel": "7",
            "exp": int(time.time()) + 3600,
        })
        result = self.validator.validate_autonomous_agent_token(token)
        self.assertTrue(result.is_valid)  # Still valid, just has warnings
        self.assertTrue(any("idtyp" in w for w in result.warnings))

    def test_invalid_jwt(self):
        result = self.validator.validate_autonomous_agent_token("garbage")
        self.assertFalse(result.is_valid)


class TestAgentTokenValidatorOBO(unittest.TestCase):
    """Tests for agent OBO token validation."""

    def setUp(self):
        self.validator = AgentTokenValidator()

    def test_valid_obo_token(self):
        token = _make_obo_agent_token()
        result = self.validator.validate_obo_agent_token(token)
        self.assertTrue(result.is_valid)
        self.assertTrue(result.is_agent_identity)
        self.assertIn(FACET_AGENT_IDENTITY, result.actor_facets)

    def test_missing_scp(self):
        token = _make_jwt({
            "idtyp": "user",
            "xms_act_fct": "3 9 11",
            "exp": int(time.time()) + 3600,
        })
        result = self.validator.validate_obo_agent_token(token)
        self.assertTrue(result.is_valid)  # scp warning is non-fatal
        self.assertTrue(any("scp" in w for w in result.warnings))

    def test_missing_act_fct_obo(self):
        token = _make_jwt({
            "idtyp": "user",
            "scp": "User.Read",
            "exp": int(time.time()) + 3600,
        })
        result = self.validator.validate_obo_agent_token(token)
        self.assertFalse(result.is_valid)


class TestAgentTokenValidatorAgentUser(unittest.TestCase):
    """Tests for agent user token validation."""

    def setUp(self):
        self.validator = AgentTokenValidator()

    def test_valid_agent_user_token(self):
        token = _make_agent_user_token()
        result = self.validator.validate_agent_user_token(token)
        self.assertTrue(result.is_valid)
        self.assertTrue(result.is_agent_user)
        self.assertIn(FACET_AGENT_ID_USER, result.subject_facets)

    def test_missing_agent_user_facet(self):
        token = _make_jwt({
            "idtyp": "user",
            "xms_act_fct": "3 9 11",
            "xms_sub_fct": "9 3 11",  # Missing 13 (AgentIDUser)
            "exp": int(time.time()) + 3600,
        })
        result = self.validator.validate_agent_user_token(token)
        self.assertFalse(result.is_valid)
        self.assertTrue(any("xms_sub_fct" in w for w in result.warnings))


class TestAgentTokenValidatorIncoming(unittest.TestCase):
    """Tests for incoming token validation."""

    def setUp(self):
        self.validator = AgentTokenValidator()

    def test_valid_incoming_token(self):
        token = _make_autonomous_agent_token(aud="my-agent-id")
        result = self.validator.validate_incoming_token(
            token, expected_audience="my-agent-id")
        self.assertTrue(result.is_valid)

    def test_wrong_audience(self):
        token = _make_autonomous_agent_token(aud="wrong-audience")
        result = self.validator.validate_incoming_token(
            token, expected_audience="my-agent-id")
        self.assertFalse(result.is_valid)
        self.assertTrue(any("audience" in w for w in result.warnings))

    def test_expired_token(self):
        token = _make_autonomous_agent_token(exp=int(time.time()) - 100)
        result = self.validator.validate_incoming_token(token)
        self.assertFalse(result.is_valid)
        self.assertTrue(any("expired" in w for w in result.warnings))

    def test_unknown_issuer(self):
        token = _make_jwt({
            "aud": "my-agent-id",
            "iss": "https://unknown-issuer.com/",
            "exp": int(time.time()) + 3600,
            "xms_act_fct": "3 9 11",
        })
        result = self.validator.validate_incoming_token(
            token, expected_audience="my-agent-id")
        self.assertTrue(result.is_valid)  # Warning but still valid
        self.assertTrue(any("issuer" in w.lower() for w in result.warnings))


# ============================================================================
# AgentIdentityApplication Tests
# ============================================================================

class TestAgentIdentityApplicationInit(unittest.TestCase):
    """Tests for AgentIdentityApplication initialization."""

    def test_invalid_config_type(self):
        with self.assertRaises(AgentIdentityConfigError):
            AgentIdentityApplication(config="not-a-config")

    @patch("msal.agent_identity.ConfidentialClientApplication")
    def test_valid_initialization(self, mock_cca):
        config = AgentIdentityConfig(
            blueprint_client_id="blueprint-id",
            agent_identity_client_id="agent-id",
            authority="https://login.microsoftonline.com/test-tenant",
            client_credential="secret",
        )
        app = AgentIdentityApplication(config)
        self.assertEqual(app.blueprint_client_id, "blueprint-id")
        self.assertEqual(app.agent_identity_client_id, "agent-id")
        self.assertEqual(mock_cca.call_count, 2)  # Blueprint + agent CCAs

    @patch("msal.agent_identity.ConfidentialClientApplication")
    def test_custom_token_cache(self, mock_cca):
        cache = TokenCache()
        config = AgentIdentityConfig(
            blueprint_client_id="bp",
            agent_identity_client_id="ai",
            client_credential="s",
        )
        app = AgentIdentityApplication(config, token_cache=cache)
        self.assertIs(app._token_cache, cache)


class TestAgentIdentityApplicationTokenAcquisition(unittest.TestCase):
    """Tests for agent token acquisition flows."""

    def _create_mock_app(self):
        """Create an AgentIdentityApplication with mocked CCAs."""
        with patch("msal.agent_identity.ConfidentialClientApplication") as mock_cca:
            config = AgentIdentityConfig(
                blueprint_client_id="blueprint-id",
                agent_identity_client_id="agent-id",
                authority="https://login.microsoftonline.com/test-tenant",
                client_credential="secret",
            )
            app = AgentIdentityApplication(
                config, enable_agent_token_validation=False)

            # Mock the authority instance
            mock_authority = MagicMock()
            mock_authority.instance = "login.microsoftonline.com"
            mock_authority.tenant = "test-tenant"
            app._blueprint_app.authority = mock_authority
            app._agent_app.authority = mock_authority

            return app

    def test_acquire_token_for_agent_success(self):
        app = self._create_mock_app()

        # Mock blueprint token (Step 1)
        app._blueprint_app._acquire_token_for_client = MagicMock(return_value={
            "access_token": "blueprint-token-T1",
            "expires_in": 3600,
            "token_type": "Bearer",
        })

        # Mock agent token exchange (Step 2)
        agent_token = _make_autonomous_agent_token()
        app._agent_app.client = MagicMock()
        app._agent_app.client.obtain_token_for_client = MagicMock(return_value={
            "access_token": agent_token,
            "expires_in": 3600,
            "token_type": "Bearer",
        })

        result = app.acquire_token_for_agent(
            scopes=["https://graph.microsoft.com/.default"])

        self.assertIn("access_token", result)
        self.assertEqual(result["access_token"], agent_token)

    def test_acquire_token_for_agent_blueprint_failure(self):
        app = self._create_mock_app()

        app._blueprint_app._acquire_token_for_client = MagicMock(return_value={
            "error": "invalid_client",
            "error_description": "Blueprint credentials are invalid",
        })

        result = app.acquire_token_for_agent(
            scopes=["https://graph.microsoft.com/.default"])

        self.assertIn("error", result)
        self.assertEqual(result["error"], "invalid_client")

    def test_acquire_token_for_agent_exchange_failure_retry(self):
        app = self._create_mock_app()

        # First blueprint call succeeds
        app._blueprint_app._acquire_token_for_client = MagicMock(return_value={
            "access_token": "fresh-T1",
            "expires_in": 3600,
            "token_type": "Bearer",
        })

        # Agent exchange fails with invalid_grant first, then succeeds
        agent_token = _make_autonomous_agent_token()
        call_count = [0]
        def mock_obtain(*args, **kwargs):
            call_count[0] += 1
            if call_count[0] == 1:
                return {"error": "invalid_grant", "error_description": "T1 expired"}
            return {"access_token": agent_token, "expires_in": 3600, "token_type": "Bearer"}

        app._agent_app.client = MagicMock()
        app._agent_app.client.obtain_token_for_client = MagicMock(side_effect=mock_obtain)

        result = app.acquire_token_for_agent(
            scopes=["https://graph.microsoft.com/.default"])

        self.assertIn("access_token", result)

    def test_acquire_token_on_behalf_of_user_success(self):
        app = self._create_mock_app()

        app._blueprint_app._acquire_token_for_client = MagicMock(return_value={
            "access_token": "blueprint-token-T1",
            "expires_in": 3600,
        })

        obo_token = _make_obo_agent_token()
        app._agent_app.client = MagicMock()
        app._agent_app.client.GRANT_TYPE_JWT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
        app._agent_app.client.obtain_token_by_assertion = MagicMock(return_value={
            "access_token": obo_token,
            "expires_in": 3600,
            "token_type": "Bearer",
        })

        result = app.acquire_token_on_behalf_of_user(
            user_assertion="user-token-Tc",
            scopes=["https://graph.microsoft.com/User.Read"],
        )

        self.assertIn("access_token", result)

    def test_acquire_token_on_behalf_of_user_no_assertion(self):
        app = self._create_mock_app()
        with self.assertRaises(AgentIdentityError) as ctx:
            app.acquire_token_on_behalf_of_user(
                user_assertion="", scopes=["scope"])
        self.assertIn("user_assertion", str(ctx.exception))

    def test_acquire_token_for_agent_user_both_params(self):
        app = self._create_mock_app()
        with self.assertRaises(AgentIdentityError):
            app.acquire_token_for_agent_user(
                scopes=["scope"],
                agent_user_id="id",
                agent_username="name",
            )

    def test_acquire_token_for_agent_user_no_params(self):
        app = self._create_mock_app()
        with self.assertRaises(AgentIdentityError):
            app.acquire_token_for_agent_user(scopes=["scope"])

    def test_acquire_token_for_agent_user_success(self):
        app = self._create_mock_app()

        app._blueprint_app._acquire_token_for_client = MagicMock(return_value={
            "access_token": "blueprint-token-T1",
            "expires_in": 3600,
        })

        user_token = _make_agent_user_token()
        app._agent_app.client = MagicMock()
        app._agent_app.client.obtain_token_for_client = MagicMock(return_value={
            "access_token": user_token,
            "expires_in": 3600,
            "token_type": "Bearer",
        })

        result = app.acquire_token_for_agent_user(
            scopes=["https://graph.microsoft.com/.default"],
            agent_user_id="user-object-id",
        )
        self.assertIn("access_token", result)


# ============================================================================
# Token Cache Tests
# ============================================================================

class TestAgentTokenCache(unittest.TestCase):
    """Tests for agent token caching behavior."""

    def _create_app_with_cache(self):
        with patch("msal.agent_identity.ConfidentialClientApplication") as mock_cca:
            config = AgentIdentityConfig(
                blueprint_client_id="blueprint-id",
                agent_identity_client_id="agent-id",
                authority="https://login.microsoftonline.com/test-tenant",
                client_credential="secret",
            )
            cache = TokenCache()
            app = AgentIdentityApplication(
                config, token_cache=cache, enable_agent_token_validation=False)

            mock_authority = MagicMock()
            mock_authority.instance = "login.microsoftonline.com"
            mock_authority.tenant = "test-tenant"
            app._blueprint_app.authority = mock_authority
            app._agent_app.authority = mock_authority

            return app, cache

    def test_cache_agent_token(self):
        app, cache = self._create_app_with_cache()
        response = {
            "access_token": "cached-agent-token",
            "expires_in": 3600,
            "token_type": "Bearer",
        }
        app._cache_agent_token(response, ["https://graph.microsoft.com/.default"])

        # Verify it's in cache
        result = app._find_cached_agent_token(
            ["https://graph.microsoft.com/.default"])
        self.assertIsNotNone(result)
        self.assertEqual(result["access_token"], "cached-agent-token")
        self.assertEqual(result["token_source"], "cache")

    def test_cache_miss_different_scope(self):
        app, cache = self._create_app_with_cache()
        response = {
            "access_token": "cached-agent-token",
            "expires_in": 3600,
        }
        app._cache_agent_token(response, ["https://graph.microsoft.com/.default"])

        result = app._find_cached_agent_token(
            ["https://vault.azure.net/.default"])
        self.assertIsNone(result)

    def test_cache_expired_token(self):
        app, cache = self._create_app_with_cache()
        # Manually insert an expired token
        now = int(time.time())
        entry = {
            "credential_type": TokenCache.CredentialType.ACCESS_TOKEN,
            "secret": "expired-token",
            "home_account_id": None,
            "environment": "login.microsoftonline.com",
            "client_id": "agent-id",
            "target": "https://graph.microsoft.com/.default",
            "realm": "test-tenant",
            "token_type": "Bearer",
            "cached_at": str(now - 7200),
            "expires_on": str(now - 100),  # Expired
            "extended_expires_on": str(now - 100),
        }
        cache.modify(TokenCache.CredentialType.ACCESS_TOKEN, entry, entry)

        result = app._find_cached_agent_token(
            ["https://graph.microsoft.com/.default"])
        self.assertIsNone(result)

    def test_cache_blueprint_token(self):
        app, cache = self._create_app_with_cache()
        response = {
            "access_token": "blueprint-T1-token",
            "expires_in": 600,
            "token_type": "Bearer",
        }
        app._cache_blueprint_token(response, "agent-id")

        t1 = app._get_cached_blueprint_token("agent-id")
        self.assertEqual(t1, "blueprint-T1-token")

    def test_acquire_token_silent_cache_hit(self):
        app, cache = self._create_app_with_cache()
        response = {
            "access_token": "silent-token",
            "expires_in": 3600,
            "token_type": "Bearer",
        }
        app._cache_agent_token(response, ["https://graph.microsoft.com/.default"])

        result = app.acquire_token_silent(
            scopes=["https://graph.microsoft.com/.default"])
        self.assertIsNotNone(result)
        self.assertEqual(result["access_token"], "silent-token")

    def test_acquire_token_silent_force_refresh(self):
        app, cache = self._create_app_with_cache()
        response = {"access_token": "token", "expires_in": 3600}
        app._cache_agent_token(response, ["scope"])

        result = app.acquire_token_silent(scopes=["scope"], force_refresh=True)
        self.assertIsNone(result)

    def test_remove_tokens_for_agent(self):
        app, cache = self._create_app_with_cache()
        # Cache some tokens
        app._cache_agent_token(
            {"access_token": "t1", "expires_in": 3600},
            ["https://graph.microsoft.com/.default"])
        app._cache_blueprint_token(
            {"access_token": "bp1", "expires_in": 600}, "agent-id")

        app.remove_tokens_for_agent()

        # Both should be gone
        self.assertIsNone(app._find_cached_agent_token(
            ["https://graph.microsoft.com/.default"]))
        self.assertIsNone(app._get_cached_blueprint_token("agent-id"))


# ============================================================================
# Public API / Exports Tests
# ============================================================================

class TestPublicAPIExports(unittest.TestCase):
    """Verify all agent identity classes/functions are exported from msal package."""

    def test_agent_identity_application_exported(self):
        self.assertTrue(hasattr(msal, "AgentIdentityApplication"))

    def test_agent_identity_config_exported(self):
        self.assertTrue(hasattr(msal, "AgentIdentityConfig"))

    def test_agent_identity_error_exported(self):
        self.assertTrue(hasattr(msal, "AgentIdentityError"))

    def test_agent_blueprint_error_exported(self):
        self.assertTrue(hasattr(msal, "AgentBlueprintError"))

    def test_agent_token_exchange_error_exported(self):
        self.assertTrue(hasattr(msal, "AgentTokenExchangeError"))

    def test_agent_identity_config_error_exported(self):
        self.assertTrue(hasattr(msal, "AgentIdentityConfigError"))

    def test_agent_token_validator_exported(self):
        self.assertTrue(hasattr(msal, "AgentTokenValidator"))

    def test_decode_agent_token_claims_exported(self):
        self.assertTrue(hasattr(msal, "decode_agent_token_claims"))

    def test_is_agent_identity_token_exported(self):
        self.assertTrue(hasattr(msal, "is_agent_identity_token"))

    def test_is_agent_user_token_exported(self):
        self.assertTrue(hasattr(msal, "is_agent_user_token"))

    def test_get_parent_application_id_exported(self):
        self.assertTrue(hasattr(msal, "get_parent_application_id"))

    def test_agent_token_exchange_scope_exported(self):
        self.assertTrue(hasattr(msal, "AGENT_TOKEN_EXCHANGE_SCOPE"))
        self.assertEqual(
            msal.AGENT_TOKEN_EXCHANGE_SCOPE,
            "api://AzureADTokenExchange/.default")


# ============================================================================
# Error Classes Tests
# ============================================================================

class TestAgentIdentityErrors(unittest.TestCase):
    """Tests for agent identity error classes."""

    def test_agent_identity_error(self):
        err = AgentIdentityError("test error")
        self.assertEqual(str(err), "test error")
        self.assertEqual(err.error, "agent_identity_error")

    def test_agent_identity_error_custom_fields(self):
        err = AgentIdentityError(
            "msg", error="custom_error", error_description="custom desc")
        self.assertEqual(err.error, "custom_error")
        self.assertEqual(err.error_description, "custom desc")

    def test_agent_blueprint_error_inherits(self):
        err = AgentBlueprintError("bp error")
        self.assertIsInstance(err, AgentIdentityError)

    def test_agent_token_exchange_error_inherits(self):
        err = AgentTokenExchangeError("exchange error")
        self.assertIsInstance(err, AgentIdentityError)

    def test_agent_config_error_inherits(self):
        err = AgentIdentityConfigError("config error")
        self.assertIsInstance(err, AgentIdentityError)


# ============================================================================
# Validation Result Tests
# ============================================================================

class TestValidationResult(unittest.TestCase):
    """Tests for the ValidationResult class."""

    def test_default_result(self):
        result = AgentTokenValidator.ValidationResult()
        self.assertTrue(result.is_valid)
        self.assertFalse(result.is_agent_identity)
        self.assertFalse(result.is_agent_user)
        self.assertIsNone(result.parent_app_id)
        self.assertEqual(len(result.warnings), 0)

    def test_result_repr(self):
        result = AgentTokenValidator.ValidationResult(
            is_valid=True, warnings=["test"])
        repr_str = repr(result)
        self.assertIn("is_valid=True", repr_str)
        self.assertIn("test", repr_str)


if __name__ == "__main__":
    unittest.main()
