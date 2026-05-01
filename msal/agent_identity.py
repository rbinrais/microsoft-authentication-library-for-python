# ------------------------------------------------------------------------------
#
# Copyright (c) Microsoft Corporation.
# All rights reserved.
#
# This code is licensed under the MIT License.
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files(the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and / or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions :
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
# THE SOFTWARE.
#
# ------------------------------------------------------------------------------

"""Microsoft Entra Agent Identity support for MSAL Python.

This module implements support for Microsoft Entra Agent ID, enabling AI agents
to authenticate and acquire tokens using agent identities, blueprints, and
the specialized OAuth 2.0 flows defined for agents.

References (Microsoft Learn):
- What are agent identities: https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/what-is-agent-id
- Agent OAuth protocols: https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-oauth-protocols
- Agent token claims: https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-token-claims
- Autonomous agent token request:
  https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/autonomous-agent-request-tokens
- Agent OBO flow: https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-on-behalf-of-oauth-flow
- Agent autonomous app flow:
  https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-autonomous-app-oauth-flow
"""

import logging
import time
from typing import Optional, List

from .application import (
    ConfidentialClientApplication,
    _clean_up,
    _merge_claims_challenge_and_capabilities,
)
from .token_cache import TokenCache
from .authority import WORLD_WIDE
from .agent_token_validation import AgentTokenValidator

logger = logging.getLogger(__name__)

# Agent-specific constants
AGENT_TOKEN_EXCHANGE_SCOPE = "api://AzureADTokenExchange/.default"
AGENT_IDENTITY_FACET_VALUE = "11"
AGENT_USER_FACET_VALUE = "13"


class AgentIdentityError(Exception):
    """Base exception for Agent Identity operations."""
    def __init__(self, message, error=None, error_description=None):
        super().__init__(message)
        self.error = error or "agent_identity_error"
        self.error_description = error_description or message


class AgentBlueprintError(AgentIdentityError):
    """Raised when blueprint token acquisition fails."""
    pass


class AgentTokenExchangeError(AgentIdentityError):
    """Raised when the agent token exchange step fails."""
    pass


class AgentIdentityConfigError(AgentIdentityError):
    """Raised when agent identity configuration is invalid."""
    pass


class AgentIdentityConfig(object):
    """Configuration for an Agent Identity flow.

    An agent identity blueprint is a template that creates and manages
    agent identities. The blueprint holds credentials and acts as the
    parent application for agent identity impersonation.

    Reference: https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-blueprint

    :param str blueprint_client_id:
        The client ID (application ID) of the agent identity blueprint.
    :param str agent_identity_client_id:
        The client ID of the agent identity to impersonate.
    :param str authority:
        The authority URL (e.g., ``https://login.microsoftonline.com/{tenant}``).
    :param client_credential:
        The credential for the blueprint. Can be a client secret (string),
        a certificate dict, or a managed identity token provider callable.
    :param str credential_type:
        One of ``"secret"``, ``"certificate"``, ``"managed_identity"``.
        Defaults to ``"secret"``.
    """
    CREDENTIAL_TYPE_SECRET = "secret"
    CREDENTIAL_TYPE_CERTIFICATE = "certificate"
    CREDENTIAL_TYPE_MANAGED_IDENTITY = "managed_identity"

    def __init__(
        self,
        blueprint_client_id: str,
        agent_identity_client_id: str,
        authority: str = None,
        client_credential=None,
        credential_type: str = None,
    ):
        if not blueprint_client_id:
            raise AgentIdentityConfigError(
                "blueprint_client_id is required",
                error="invalid_config",
                error_description="The agent identity blueprint client ID must be provided.")
        if not agent_identity_client_id:
            raise AgentIdentityConfigError(
                "agent_identity_client_id is required",
                error="invalid_config",
                error_description="The agent identity client ID must be provided.")
        self.blueprint_client_id = blueprint_client_id
        self.agent_identity_client_id = agent_identity_client_id
        self.authority = authority or "https://{}/common".format(WORLD_WIDE)
        self.client_credential = client_credential
        self.credential_type = credential_type or self.CREDENTIAL_TYPE_SECRET


class AgentIdentityApplication(object):
    """Client application for Microsoft Entra Agent Identity flows.

    This class implements the specialized OAuth 2.0 flows for AI agents
    as defined in Microsoft Entra Agent ID. It supports:

    - **Autonomous agent flow**: Agent acts on its own behalf using
      client credentials with a two-step token exchange.
    - **Agent OBO flow**: Agent acts on behalf of a signed-in user
      with a multi-step token exchange.
    - **Agent user flow**: Agent acts using an agent user principal.

    All agent entities operate as confidential clients. Interactive flows
    (``/authorize`` endpoint) are NOT supported for agent identities.

    Reference: https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-oauth-protocols

    Usage::

        import msal

        config = msal.AgentIdentityConfig(
            blueprint_client_id="<blueprint-app-id>",
            agent_identity_client_id="<agent-identity-app-id>",
            authority="https://login.microsoftonline.com/<tenant-id>",
            client_credential="<blueprint-client-secret>",
        )
        app = msal.AgentIdentityApplication(config)

        # Autonomous agent: acquire token for the agent itself
        result = app.acquire_token_for_agent(
            scopes=["https://graph.microsoft.com/.default"],
        )

        # Agent OBO: act on behalf of a user
        result = app.acquire_token_on_behalf_of_user(
            user_assertion="<user-access-token>",
            scopes=["https://graph.microsoft.com/.default"],
        )
    """
    # Telemetry API IDs for agent identity methods
    ACQUIRE_TOKEN_FOR_AGENT_ID = "950"
    ACQUIRE_TOKEN_AGENT_OBO_ID = "951"
    ACQUIRE_TOKEN_AGENT_USER_ID = "952"
    ACQUIRE_BLUEPRINT_TOKEN_ID = "953"
    VALIDATE_AGENT_TOKEN_ID = "954"

    _TOKEN_SOURCE = "token_source"
    _TOKEN_SOURCE_IDP = "identity_provider"
    _TOKEN_SOURCE_CACHE = "cache"

    def __init__(
        self,
        config: AgentIdentityConfig,
        *,
        token_cache: TokenCache = None,
        http_client=None,
        http_cache=None,
        client_capabilities: Optional[List[str]] = None,
        enable_agent_token_validation: bool = True,
    ):
        """Create an AgentIdentityApplication instance.

        :param config:
            An :class:`AgentIdentityConfig` object with blueprint and agent
            identity details.
        :param token_cache:
            Optional. A :class:`msal.TokenCache` for caching tokens.
        :param http_client:
            Optional. An HTTP client (e.g. ``requests.Session()``).
        :param http_cache:
            Optional. HTTP-level cache for OIDC discovery responses.
        :param client_capabilities:
            Optional. List of client capabilities (e.g. ``["CP1"]``).
        :param enable_agent_token_validation:
            Optional. If True (default), validates agent-specific claims in
            acquired tokens.
        """
        if not isinstance(config, AgentIdentityConfig):
            raise AgentIdentityConfigError(
                "config must be an AgentIdentityConfig instance",
                error="invalid_config",
                error_description="Expected AgentIdentityConfig, got {}".format(
                    type(config).__name__))

        self._config = config
        self._token_cache = token_cache or TokenCache()
        self._http_client = http_client
        self._http_cache = http_cache
        self._client_capabilities = client_capabilities
        self._enable_validation = enable_agent_token_validation
        self._validator = AgentTokenValidator()

        # Create the blueprint CCA for Step 1 (blueprint token acquisition)
        self._blueprint_app = ConfidentialClientApplication(
            client_id=config.blueprint_client_id,
            client_credential=config.client_credential,
            authority=config.authority,
            token_cache=self._token_cache,
            http_client=http_client,
            http_cache=http_cache,
            client_capabilities=client_capabilities,
        )

        # Create the agent identity CCA for Step 2 (agent token exchange)
        # The agent identity uses the blueprint token (T1) as its client_assertion
        # This is a placeholder — actual credential is set dynamically per-request
        self._agent_app = ConfidentialClientApplication(
            client_id=config.agent_identity_client_id,
            client_credential={"client_assertion": "placeholder"},
            authority=config.authority,
            token_cache=self._token_cache,
            http_client=http_client,
            http_cache=http_cache,
        )

    @property
    def blueprint_client_id(self) -> str:
        """The client ID of the agent identity blueprint."""
        return self._config.blueprint_client_id

    @property
    def agent_identity_client_id(self) -> str:
        """The client ID of the agent identity."""
        return self._config.agent_identity_client_id

    def _acquire_blueprint_token(
        self,
        agent_identity_client_id: str = None,
        claims_challenge: str = None,
    ) -> dict:
        """Step 1: Acquire an exchange token (T1) from the blueprint.

        This performs a client_credentials grant with the special scope
        ``api://AzureADTokenExchange/.default`` and the ``fmi_path`` parameter
        set to the target agent identity client ID.

        Reference: https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/autonomous-agent-request-tokens

        POST /oauth2/v2.0/token
            client_id=AgentBlueprint
            scope=api://AzureADTokenExchange/.default
            fmi_path=AgentIdentity
            client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
            client_assertion=<credential>
            grant_type=client_credentials

        :returns: A dict with ``access_token`` (the T1 exchange token) on success,
            or ``error`` and ``error_description`` on failure.
        """
        target_agent_id = agent_identity_client_id or self._config.agent_identity_client_id

        # Use the blueprint CCA's internal client to make the request
        # We need to inject the fmi_path parameter
        response = self._blueprint_app._acquire_token_for_client(
            scopes=[AGENT_TOKEN_EXCHANGE_SCOPE],
            refresh_reason="agent_blueprint_token",
            data={"fmi_path": target_agent_id},
            claims_challenge=claims_challenge,
        )

        if "error" in response:
            logger.error(
                "Blueprint token acquisition failed: %s - %s",
                response.get("error"),
                response.get("error_description", ""),
            )
        else:
            logger.debug(
                "Blueprint token (T1) acquired for agent identity %s",
                target_agent_id,
            )
            # Cache the T1 token with a special key
            self._cache_blueprint_token(response, target_agent_id)

        return response

    def _cache_blueprint_token(self, response, agent_identity_client_id):
        """Cache the blueprint exchange token (T1) with agent-specific key."""
        if "access_token" not in response:
            return
        now = int(time.time())
        expires_in = int(response.get("expires_in", 600))
        entry = {
            "credential_type": TokenCache.CredentialType.ACCESS_TOKEN,
            "secret": response["access_token"],
            "home_account_id": None,
            "environment": self._blueprint_app.authority.instance,
            "client_id": self._config.blueprint_client_id,
            "target": AGENT_TOKEN_EXCHANGE_SCOPE,
            "realm": self._blueprint_app.authority.tenant,
            "token_type": response.get("token_type", "Bearer"),
            "cached_at": str(now),
            "expires_on": str(now + expires_in),
            "extended_expires_on": str(now + expires_in),
            "agent_identity_client_id": agent_identity_client_id,
        }
        self._token_cache.modify(
            TokenCache.CredentialType.ACCESS_TOKEN, entry, entry)

    def _get_cached_blueprint_token(self, agent_identity_client_id):
        """Look up a cached blueprint exchange token (T1)."""
        now = int(time.time())
        matches = self._token_cache.search(
            TokenCache.CredentialType.ACCESS_TOKEN,
            target=[AGENT_TOKEN_EXCHANGE_SCOPE],
            query={
                "client_id": self._config.blueprint_client_id,
                "environment": self._blueprint_app.authority.instance,
                "realm": self._blueprint_app.authority.tenant,
                "home_account_id": None,
            },
        )
        for entry in matches:
            if int(entry.get("expires_on", 0)) > now + 60:  # 60s buffer
                return entry.get("secret")
        return None

    def _exchange_t1_for_resource_token(
        self,
        t1_token: str,
        scopes: List[str],
        claims_challenge: Optional[str] = None,
    ) -> dict:
        """Exchange a blueprint T1 token for an agent identity resource token.

        POST /oauth2/v2.0/token
            client_id=AgentIdentity
            scope=<resource>/.default
            client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
            client_assertion=T1
            grant_type=client_credentials
        """
        return self._agent_app.client.obtain_token_for_client(
            scope=scopes,
            headers={},
            data={
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": t1_token,
                "claims": _merge_claims_challenge_and_capabilities(
                    self._client_capabilities, claims_challenge) if claims_challenge else None,
            },
        )

    def _finalize_agent_response(self, response: dict, scopes: List[str]) -> None:
        """Tag, validate, and cache a successful agent token response.

        Mutates ``response`` in place to set the token source marker.
        """
        response[self._TOKEN_SOURCE] = self._TOKEN_SOURCE_IDP
        if self._enable_validation:
            validation_result = self._validator.validate_autonomous_agent_token(
                response["access_token"])
            if not validation_result.is_valid:
                logger.warning(
                    "Agent token validation warning: %s",
                    ", ".join(validation_result.warnings))
        self._cache_agent_token(response, scopes)
        logger.debug("Agent identity token acquired for scopes: %s", scopes)

    def acquire_token_for_agent(
        self,
        scopes: List[str],
        *,
        claims_challenge: str = None,
        force_refresh: bool = False,
    ) -> dict:
        """Acquire a token for the agent identity acting autonomously.

        This implements the **Autonomous App Flow** — a two-step token
        exchange where the blueprint first acquires an exchange token (T1),
        then the agent identity uses T1 to acquire a resource access token.

        Reference:
        https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-autonomous-app-oauth-flow

        :param list[str] scopes:
            Scopes for the target resource (e.g. ``["https://graph.microsoft.com/.default"]``).
        :param str claims_challenge:
            Optional claims challenge from the resource provider.
        :param bool force_refresh:
            If True, skip cache and acquire a fresh token.

        :returns: A dict with:
            - ``access_token``, ``token_type``, ``expires_in`` on success
            - ``error``, ``error_description`` on failure
            - ``token_source`` indicating ``"cache"`` or ``"identity_provider"``
        """
        # Step 0: Check cache for a matching agent identity token
        if not force_refresh and not claims_challenge:
            cached = self._find_cached_agent_token(scopes)
            if cached:
                return cached

        # Step 1: Acquire blueprint exchange token T1
        t1_token = self._get_cached_blueprint_token(
            self._config.agent_identity_client_id)
        if not t1_token or force_refresh:
            blueprint_response = self._acquire_blueprint_token(
                claims_challenge=claims_challenge)
            if "error" in blueprint_response:
                return _clean_up(blueprint_response)
            t1_token = blueprint_response["access_token"]

        # Step 2: Exchange T1 for agent identity resource token
        response = self._exchange_t1_for_resource_token(
            t1_token, scopes, claims_challenge)

        if "access_token" in response:
            self._finalize_agent_response(response, scopes)
            return _clean_up(response)

        logger.error(
            "Agent token exchange failed: %s - %s",
            response.get("error", "unknown"),
            response.get("error_description", ""),
        )

        # Step 3: T1 may have expired — retry once with a fresh blueprint token
        if response.get("error") == "invalid_grant":
            logger.info("Retrying with fresh blueprint token...")
            blueprint_response = self._acquire_blueprint_token(
                claims_challenge=claims_challenge)
            if "error" not in blueprint_response:
                response = self._exchange_t1_for_resource_token(
                    blueprint_response["access_token"], scopes, claims_challenge)
                if "access_token" in response:
                    self._finalize_agent_response(response, scopes)

        return _clean_up(response)

    def acquire_token_on_behalf_of_user(
        self,
        user_assertion: str,
        scopes: List[str],
        *,
        claims_challenge: str = None,
    ) -> dict:
        """Acquire a token for the agent identity acting on behalf of a user.

        This implements the **Agent On-Behalf-Of Flow** — a multi-step
        exchange where the blueprint acquires T1, then the agent identity
        presents both T1 and the user's access token (Tc) to get a
        delegated resource token.

        Reference: https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-on-behalf-of-oauth-flow

        POST /oauth2/v2.0/token
            client_id=AgentIdentity
            scope=<resource>/scope1
            client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
            client_assertion=T1
            grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
            assertion=Tc (user token, aud=AgentIdentity Blueprint)
            requested_token_use=on_behalf_of

        :param str user_assertion:
            The user's access token (Tc) received by the agent.
        :param list[str] scopes:
            Scopes for the target resource.
        :param str claims_challenge:
            Optional claims challenge.

        :returns: A dict with ``access_token`` on success, or ``error`` on failure.
        """
        if not user_assertion:
            raise AgentIdentityError(
                "user_assertion is required for agent OBO flow",
                error="invalid_request",
                error_description="A user access token (assertion) must be provided.")

        # Step 1: Acquire blueprint exchange token T1
        t1_token = self._get_cached_blueprint_token(
            self._config.agent_identity_client_id)
        if not t1_token:
            blueprint_response = self._acquire_blueprint_token(
                claims_challenge=claims_challenge)
            if "error" in blueprint_response:
                return _clean_up(blueprint_response)
            t1_token = blueprint_response["access_token"]

        # Step 2: OBO exchange with T1 + user assertion
        response = self._agent_app.client.obtain_token_by_assertion(
            user_assertion,
            self._agent_app.client.GRANT_TYPE_JWT,
            scope=scopes,
            data={
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": t1_token,
                "requested_token_use": "on_behalf_of",
                "claims": _merge_claims_challenge_and_capabilities(
                    self._client_capabilities, claims_challenge) if claims_challenge else None,
            },
            headers={},
        )

        if "access_token" in response:
            response[self._TOKEN_SOURCE] = self._TOKEN_SOURCE_IDP
            if self._enable_validation:
                validation_result = self._validator.validate_obo_agent_token(
                    response["access_token"])
                if not validation_result.is_valid:
                    logger.warning(
                        "Agent OBO token validation warning: %s",
                        ", ".join(validation_result.warnings))
            self._cache_agent_token(response, scopes)
        else:
            logger.error(
                "Agent OBO flow failed: %s - %s",
                response.get("error", "unknown"),
                response.get("error_description", ""),
            )

        return _clean_up(response)

    def acquire_token_for_agent_user(
        self,
        scopes: List[str],
        *,
        agent_user_id: str = None,
        agent_username: str = None,
        claims_challenge: str = None,
    ) -> dict:
        """Acquire a token for an agent user (agent with its own user principal).

        This implements the **Agent User Flow** — where an agent operates
        using a user principal created specifically for agents (e.g., for
        agents needing a mailbox or Teams presence).

        Reference: https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-user-oauth-flow

        :param list[str] scopes:
            Scopes for the target resource.
        :param str agent_user_id:
            The object ID of the agent user. Mutually exclusive with ``agent_username``.
        :param str agent_username:
            The UPN of the agent user. Mutually exclusive with ``agent_user_id``.
        :param str claims_challenge:
            Optional claims challenge.

        :returns: A dict with ``access_token`` on success, or ``error`` on failure.
        """
        if agent_user_id and agent_username:
            raise AgentIdentityError(
                "Provide either agent_user_id or agent_username, not both",
                error="invalid_request",
                error_description="agent_user_id and agent_username are mutually exclusive.")
        if not agent_user_id and not agent_username:
            raise AgentIdentityError(
                "Either agent_user_id or agent_username is required",
                error="invalid_request",
                error_description="Provide agent_user_id or agent_username.")

        # Step 1: Acquire blueprint exchange token T1
        t1_token = self._get_cached_blueprint_token(
            self._config.agent_identity_client_id)
        if not t1_token:
            blueprint_response = self._acquire_blueprint_token(
                claims_challenge=claims_challenge)
            if "error" in blueprint_response:
                return _clean_up(blueprint_response)
            t1_token = blueprint_response["access_token"]

        # Step 2: Acquire token for agent user
        data = {
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": t1_token,
            "claims": _merge_claims_challenge_and_capabilities(
                self._client_capabilities, claims_challenge) if claims_challenge else None,
        }
        if agent_user_id:
            data["agent_user_id"] = agent_user_id
        if agent_username:
            data["agent_username"] = agent_username

        response = self._agent_app.client.obtain_token_for_client(
            scope=scopes,
            headers={},
            data=data,
        )

        if "access_token" in response:
            response[self._TOKEN_SOURCE] = self._TOKEN_SOURCE_IDP
            if self._enable_validation:
                validation_result = self._validator.validate_agent_user_token(
                    response["access_token"])
                if not validation_result.is_valid:
                    logger.warning(
                        "Agent user token validation warning: %s",
                        ", ".join(validation_result.warnings))
            self._cache_agent_token(response, scopes)
        else:
            logger.error(
                "Agent user flow failed: %s - %s",
                response.get("error", "unknown"),
                response.get("error_description", ""),
            )

        return _clean_up(response)

    def acquire_token_silent(
        self,
        scopes: List[str],
        *,
        force_refresh: bool = False,
        claims_challenge: str = None,
    ) -> Optional[dict]:
        """Attempt to acquire a cached agent identity token silently.

        Looks for a cached access token matching the given scopes. If found
        and still valid, returns it. Otherwise, returns None (caller should
        use one of the acquire_token_for_agent* methods).

        :param list[str] scopes: Target scopes.
        :param bool force_refresh: If True, bypass cache.
        :param str claims_challenge: Optional claims challenge.
        :returns: A dict with ``access_token`` or None.
        """
        if force_refresh:
            return None
        return self._find_cached_agent_token(scopes)

    def _find_cached_agent_token(self, scopes):
        """Search cache for a valid agent identity access token."""
        now = int(time.time())
        matches = self._token_cache.search(
            TokenCache.CredentialType.ACCESS_TOKEN,
            target=sorted(scopes),
            query={
                "client_id": self._config.agent_identity_client_id,
                "environment": self._blueprint_app.authority.instance,
                "realm": self._blueprint_app.authority.tenant,
                "home_account_id": None,
            },
        )
        for entry in matches:
            expires_on = int(entry.get("expires_on", 0))
            if expires_on > now + 5 * 60:  # 5-minute buffer
                result = {
                    "access_token": entry["secret"],
                    "token_type": entry.get("token_type", "Bearer"),
                    "expires_in": expires_on - now,
                    self._TOKEN_SOURCE: self._TOKEN_SOURCE_CACHE,
                }
                if "refresh_on" in entry:
                    refresh_on = int(entry["refresh_on"])
                    result["refresh_on"] = refresh_on
                    if refresh_on < now:
                        break  # Token is aging, break to try refresh
                logger.debug("Agent token cache hit for scopes: %s", scopes)
                return result
        return None

    def _cache_agent_token(self, response, scopes):
        """Cache an agent identity access token."""
        if "access_token" not in response:
            return
        now = int(time.time())
        expires_in = int(response.get("expires_in", 3600))
        target = " ".join(sorted(scopes))
        entry = {
            "credential_type": TokenCache.CredentialType.ACCESS_TOKEN,
            "secret": response["access_token"],
            "home_account_id": None,
            "environment": self._blueprint_app.authority.instance,
            "client_id": self._config.agent_identity_client_id,
            "target": target,
            "realm": self._blueprint_app.authority.tenant,
            "token_type": response.get("token_type", "Bearer"),
            "cached_at": str(now),
            "expires_on": str(now + expires_in),
            "extended_expires_on": str(now + int(
                response.get("ext_expires_in", expires_in))),
        }
        if "refresh_in" in response:
            entry["refresh_on"] = str(now + int(response["refresh_in"]))
        self._token_cache.modify(
            TokenCache.CredentialType.ACCESS_TOKEN, entry, entry)

    def refresh_agent_token(
        self,
        scopes: List[str],
        refresh_token: str,
        *,
        claims_challenge: str = None,
    ) -> dict:
        """Refresh an agent identity token using a refresh token.

        Agent identities support refresh tokens for background operations.

        Reference:
        https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-on-behalf-of-oauth-flow#refresh-token-support

        POST /oauth2/v2.0/token
            client_id=AgentIdentity
            scope=<resource>/scope1
            client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
            client_assertion=T1
            grant_type=refresh_token
            refresh_token=<agent_refresh_token>

        :param list[str] scopes: Target scopes.
        :param str refresh_token: The refresh token.
        :param str claims_challenge: Optional claims challenge.
        :returns: A dict with ``access_token`` on success, or ``error`` on failure.
        """
        # First ensure we have a valid T1
        t1_token = self._get_cached_blueprint_token(
            self._config.agent_identity_client_id)
        if not t1_token:
            blueprint_response = self._acquire_blueprint_token(
                claims_challenge=claims_challenge)
            if "error" in blueprint_response:
                return _clean_up(blueprint_response)
            t1_token = blueprint_response["access_token"]

        response = self._agent_app.client.obtain_token_by_refresh_token(
            refresh_token,
            scope=scopes,
            data={
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": t1_token,
                "claims": _merge_claims_challenge_and_capabilities(
                    self._client_capabilities, claims_challenge) if claims_challenge else None,
            },
            headers={},
        )

        if "access_token" in response:
            response[self._TOKEN_SOURCE] = self._TOKEN_SOURCE_IDP
            self._cache_agent_token(response, scopes)

        return _clean_up(response)

    def remove_tokens_for_agent(self):
        """Remove all cached tokens for this agent identity."""
        for entry in list(self._token_cache.search(
            TokenCache.CredentialType.ACCESS_TOKEN,
            query={
                "client_id": self._config.agent_identity_client_id,
                "environment": self._blueprint_app.authority.instance,
                "home_account_id": None,
            },
        )):
            self._token_cache.remove_at(entry)
        # Also remove blueprint exchange tokens
        for entry in list(self._token_cache.search(
            TokenCache.CredentialType.ACCESS_TOKEN,
            target=[AGENT_TOKEN_EXCHANGE_SCOPE],
            query={
                "client_id": self._config.blueprint_client_id,
                "environment": self._blueprint_app.authority.instance,
                "home_account_id": None,
            },
        )):
            self._token_cache.remove_at(entry)

    def validate_incoming_token(self, token: str) -> "AgentTokenValidator.ValidationResult":
        """Validate an incoming access token sent to this agent as an API.

        Agents can accept requests from other clients, users, and agents.
        Those requests can be secured using access tokens issued by
        Microsoft Entra ID. This method validates such tokens.

        Reference: https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/what-is-agent-id

        :param str token: The access token to validate.
        :returns: An :class:`AgentTokenValidator.ValidationResult`.
        """
        return self._validator.validate_incoming_token(
            token,
            expected_audience=self._config.agent_identity_client_id,
        )
