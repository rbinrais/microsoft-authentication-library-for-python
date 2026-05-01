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

"""Agent token validation for Microsoft Entra Agent ID.

This module provides validation logic for agent identity tokens,
including parsing and verifying agent-specific claims such as
xms_act_fct, xms_sub_fct, xms_tnt_fct, xms_par_app_azp, and xms_idrel.

Reference: https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-token-claims
"""

import json
import logging
import base64
from typing import Optional, Set

logger = logging.getLogger(__name__)

# Agent facet constants from Microsoft Learn
# https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-token-claims
FACET_AGENT_IDENTITY = "11"      # AgentIdentity
FACET_AGENT_ID_USER = "13"       # AgentIDUser

# xms_idrel values
IDREL_MEMBER_USER = "1"
IDREL_MSA_MEMBER_USER = "3"
IDREL_GUEST_USER = "5"
IDREL_SERVICE_PRINCIPAL = "7"
IDREL_DEVICE_PRINCIPAL = "9"
IDREL_GDAP_USER = "11"
IDREL_SPLESS_APPLICATION = "13"
IDREL_PASSTHROUGH = "15"
IDREL_FEDERATED_MANAGED_IDENTITY = "33"


def _decode_jwt_part(part: str) -> dict:
    """Decode a base64url-encoded JWT part (header or payload) without verification."""
    # Add padding if needed
    padded = part + "=" * (4 - len(part) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded)
        return json.loads(decoded)
    except Exception:
        return {}


def decode_agent_token_claims(token: str) -> dict:
    """Decode the claims from a JWT token without cryptographic verification.

    This is for claim inspection only — it does NOT verify the signature.
    Signature verification should be done by the identity platform or
    a dedicated JWT library.

    :param str token: A JWT access token string.
    :returns: A dict of claims from the token payload.
    """
    parts = token.split(".")
    if len(parts) != 3:
        logger.warning("Token does not appear to be a valid JWT (expected 3 parts)")
        return {}
    return _decode_jwt_part(parts[1])


def parse_facet_claim(claim_value: str) -> Set[str]:
    """Parse a space-separated facet claim into a set of values.

    Agent facet claims (xms_act_fct, xms_sub_fct, xms_tnt_fct) are
    multivalued, space-separated strings of odd integers.

    Example: ``"3 9 11"`` → ``{"3", "9", "11"}``

    :param str claim_value: The raw claim value.
    :returns: A set of individual facet values.
    """
    if not claim_value:
        return set()
    return set(claim_value.strip().split())


def is_agent_identity_token(claims: dict) -> bool:
    """Check if the given token claims indicate an agent identity token.

    A token is considered an agent identity token if the ``xms_act_fct``
    or ``xms_sub_fct`` claim contains the value ``11`` (AgentIdentity).

    :param dict claims: Decoded JWT claims.
    :returns: True if this is an agent identity token.
    """
    act_fct = parse_facet_claim(claims.get("xms_act_fct", ""))
    sub_fct = parse_facet_claim(claims.get("xms_sub_fct", ""))
    return FACET_AGENT_IDENTITY in act_fct or FACET_AGENT_IDENTITY in sub_fct


def is_agent_user_token(claims: dict) -> bool:
    """Check if the given token claims indicate an agent user token.

    An agent user token has ``xms_sub_fct`` containing ``13`` (AgentIDUser).

    :param dict claims: Decoded JWT claims.
    :returns: True if this is an agent user token.
    """
    sub_fct = parse_facet_claim(claims.get("xms_sub_fct", ""))
    return FACET_AGENT_ID_USER in sub_fct


def get_parent_application_id(claims: dict) -> Optional[str]:
    """Extract the parent application (blueprint) client ID from the token.

    The ``xms_par_app_azp`` claim identifies the agent identity blueprint
    that is the parent of the agent identity.

    :param dict claims: Decoded JWT claims.
    :returns: The parent application GUID or None.
    """
    return claims.get("xms_par_app_azp")


def get_identity_relationship(claims: dict) -> Set[str]:
    """Extract the identity relationship values from the token.

    The ``xms_idrel`` claim indicates the relationship between the
    token subject and the resource tenant.

    :param dict claims: Decoded JWT claims.
    :returns: A set of identity relationship values.
    """
    return parse_facet_claim(claims.get("xms_idrel", ""))


class AgentTokenValidator(object):
    """Validates agent identity tokens based on Microsoft Entra Agent ID claims.

    This validator inspects agent-specific claims in access tokens to
    ensure they conform to the expected patterns for different agent flows.

    Note: This performs claim-level validation only. Cryptographic signature
    verification should be handled separately (e.g., by the token endpoint
    or a JWT validation library).

    Reference: https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-token-claims
    """

    class ValidationResult(object):
        """Result of an agent token validation."""
        def __init__(self, is_valid=True, warnings=None, claims=None):
            self.is_valid = is_valid
            self.warnings = warnings or []
            self.claims = claims or {}
            self.is_agent_identity = False
            self.is_agent_user = False
            self.parent_app_id = None
            self.actor_facets = set()
            self.subject_facets = set()
            self.tenant_facets = set()
            self.identity_relationship = set()

        def __repr__(self):
            return (
                "ValidationResult(is_valid={}, is_agent_identity={}, "
                "is_agent_user={}, warnings={})".format(
                    self.is_valid, self.is_agent_identity,
                    self.is_agent_user, self.warnings))

    def _parse_common_agent_claims(self, claims, result):
        """Parse common agent claims into the validation result."""
        result.claims = claims
        result.actor_facets = parse_facet_claim(claims.get("xms_act_fct", ""))
        result.subject_facets = parse_facet_claim(claims.get("xms_sub_fct", ""))
        result.tenant_facets = parse_facet_claim(claims.get("xms_tnt_fct", ""))
        result.identity_relationship = get_identity_relationship(claims)
        result.parent_app_id = get_parent_application_id(claims)
        result.is_agent_identity = is_agent_identity_token(claims)
        result.is_agent_user = is_agent_user_token(claims)

    def validate_autonomous_agent_token(self, token: str) -> "ValidationResult":
        """Validate a token from the autonomous agent flow.

        Expected claims for autonomous agent:
        - ``idtyp`` = ``app``
        - ``xms_act_fct`` contains ``11`` (AgentIdentity)
        - ``xms_sub_fct`` contains ``11`` (AgentIdentity)
        - ``xms_idrel`` contains ``7`` (ServicePrincipal)

        Reference:
        https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-token-claims#agent-identity-acting-autonomously

        :param str token: The JWT access token.
        :returns: A :class:`ValidationResult`.
        """
        result = self.ValidationResult()
        claims = decode_agent_token_claims(token)
        if not claims:
            result.is_valid = False
            result.warnings.append("Unable to decode token claims")
            return result

        self._parse_common_agent_claims(claims, result)

        # Validate autonomous agent expectations
        idtyp = claims.get("idtyp", "")
        if idtyp != "app":
            result.warnings.append(
                "Expected idtyp='app' for autonomous agent, got '{}'".format(idtyp))

        if FACET_AGENT_IDENTITY not in result.actor_facets:
            result.warnings.append(
                "Expected xms_act_fct to contain '11' (AgentIdentity)")
            result.is_valid = False

        if FACET_AGENT_IDENTITY not in result.subject_facets:
            result.warnings.append(
                "Expected xms_sub_fct to contain '11' (AgentIdentity)")

        if IDREL_SERVICE_PRINCIPAL not in result.identity_relationship:
            result.warnings.append(
                "Expected xms_idrel to contain '7' (ServicePrincipal)")

        return result

    def validate_obo_agent_token(self, token: str) -> "ValidationResult":
        """Validate a token from the agent on-behalf-of flow.

        Expected claims for agent OBO:
        - ``idtyp`` = ``user``
        - ``xms_act_fct`` contains ``11`` (AgentIdentity)
        - ``scp`` contains delegated permissions

        Reference:
        https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-token-claims#agent-identity-acting-on-behalf-of-a-human-user

        :param str token: The JWT access token.
        :returns: A :class:`ValidationResult`.
        """
        result = self.ValidationResult()
        claims = decode_agent_token_claims(token)
        if not claims:
            result.is_valid = False
            result.warnings.append("Unable to decode token claims")
            return result

        self._parse_common_agent_claims(claims, result)

        idtyp = claims.get("idtyp", "")
        if idtyp != "user":
            result.warnings.append(
                "Expected idtyp='user' for agent OBO, got '{}'".format(idtyp))

        if FACET_AGENT_IDENTITY not in result.actor_facets:
            result.warnings.append(
                "Expected xms_act_fct to contain '11' (AgentIdentity)")
            result.is_valid = False

        if not claims.get("scp"):
            result.warnings.append(
                "Expected 'scp' claim with delegated permissions for agent OBO")

        return result

    def validate_agent_user_token(self, token: str) -> "ValidationResult":
        """Validate a token from the agent user flow.

        Expected claims for agent user:
        - ``idtyp`` = ``user``
        - ``xms_act_fct`` contains ``11`` (AgentIdentity)
        - ``xms_sub_fct`` contains ``13`` (AgentIDUser)

        Reference:
        https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-token-claims#agent-identity-acts-autonomously-via-agent-user

        :param str token: The JWT access token.
        :returns: A :class:`ValidationResult`.
        """
        result = self.ValidationResult()
        claims = decode_agent_token_claims(token)
        if not claims:
            result.is_valid = False
            result.warnings.append("Unable to decode token claims")
            return result

        self._parse_common_agent_claims(claims, result)

        idtyp = claims.get("idtyp", "")
        if idtyp != "user":
            result.warnings.append(
                "Expected idtyp='user' for agent user flow, got '{}'".format(idtyp))

        if FACET_AGENT_IDENTITY not in result.actor_facets:
            result.warnings.append(
                "Expected xms_act_fct to contain '11' (AgentIdentity)")
            result.is_valid = False

        if FACET_AGENT_ID_USER not in result.subject_facets:
            result.warnings.append(
                "Expected xms_sub_fct to contain '13' (AgentIDUser)")
            result.is_valid = False

        return result

    def validate_incoming_token(
        self,
        token: str,
        expected_audience: str = None,
    ) -> "ValidationResult":
        """Validate an incoming token sent to this agent as an API.

        This is for agents that receive requests secured by access tokens.
        It checks standard claims (aud, iss, exp) and agent-specific claims.

        :param str token: The JWT access token to validate.
        :param str expected_audience: The expected audience (agent identity client ID).
        :returns: A :class:`ValidationResult`.
        """
        result = self.ValidationResult()
        claims = decode_agent_token_claims(token)
        if not claims:
            result.is_valid = False
            result.warnings.append("Unable to decode token claims")
            return result

        self._parse_common_agent_claims(claims, result)

        # Check audience
        aud = claims.get("aud", "")
        if expected_audience and aud != expected_audience:
            result.is_valid = False
            result.warnings.append(
                "Token audience '{}' does not match expected '{}'".format(
                    aud, expected_audience))

        # Check expiration
        import time
        exp = claims.get("exp")
        if exp and int(exp) < time.time():
            result.is_valid = False
            result.warnings.append("Token has expired")

        # Check issuer is a known Microsoft STS
        iss = claims.get("iss", "")
        if iss and "sts.windows.net" not in iss and "login.microsoftonline.com" not in iss:
            result.warnings.append(
                "Issuer '{}' is not a recognized Microsoft STS".format(iss))

        return result
