# Microsoft Entra Agent Identity Support in MSAL Python

> **Preview Feature** — Microsoft Entra Agent ID is currently in public preview.
> APIs and behavior are subject to change.

## Overview

[Microsoft Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/what-is-agent-id)
introduces a new identity model for AI agents in the Microsoft identity platform.
This MSAL Python extension provides first-class support for agent identity token
acquisition, caching, and validation.

### Key Concepts

| Concept | Description |
|---------|-------------|
| **Blueprint** | A template application (confidential client) that creates and manages agent identities. Holds the credentials. |
| **Agent Identity** | A child identity (Federated Managed Identity / FMI) impersonated by a blueprint using `fmi_path`. |
| **Agent User** | An end user represented in the context of an agent identity, with additional claims. |
| **Two-Step Token Exchange** | Blueprint acquires a T1 token with `scope=api://AzureADTokenExchange/.default`, then exchanges it for a resource token. |

### Supported Flows

| Flow | Description | Use Case |
|------|-------------|----------|
| **Autonomous Agent** | Blueprint → T1 → resource token (client_credentials) | Background agents without user interaction |
| **Agent OBO** | Blueprint + user assertion → T1 → resource token | Agent acting on behalf of a signed-in user |
| **Agent User** | Blueprint → T1 → resource token with agent_user_id | Agent operating as a specific agent user identity |

### Microsoft Learn References

- [What are agent identities?](https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/what-is-agent-id)
- [Agent OAuth protocols](https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-oauth-protocols)
- [Agent token claims](https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-token-claims)
- [Agent blueprints](https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-blueprint)
- [Autonomous agent app flow](https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-autonomous-app-oauth-flow)
- [Agent OBO flow](https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/agent-on-behalf-of-oauth-flow)
- [Autonomous agent token request](https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/autonomous-agent-request-tokens)
- [Configure apps for agent identity](https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/configure-apps-for-agent-id)

---

## Architecture

```
┌──────────────────────────────────────────────────────────┐
│                 AgentIdentityApplication                 │
│                                                          │
│  ┌─────────────────┐   ┌──────────────────────────────┐  │
│  │ AgentIdentity-  │   │   ConfidentialClient-        │  │
│  │ Config          │   │   Application (blueprint)    │  │
│  │ • blueprint_id  │   │   • acquires T1 token        │  │
│  │ • agent_id      │   │   • fmi_path impersonation   │  │
│  │ • credential    │   └───────────┬──────────────────┘  │
│  │ • authority     │               │ T1 exchange         │
│  └─────────────────┘   ┌───────────▼──────────────────┐  │
│                        │   ConfidentialClient-        │  │
│                        │   Application (agent)        │  │
│                        │   • exchanges T1 for token   │  │
│                        │   • jwt-bearer grant         │  │
│                        └──────────────────────────────┘  │
│                                                          │
│  ┌────────────────────┐   ┌───────────────────────────┐  │
│  │  Token Cache       │   │  AgentTokenValidator      │  │
│  │  • blueprint T1s   │   │  • autonomous validation  │  │
│  │  • agent tokens    │   │  • OBO validation         │  │
│  │  • scoped lookup   │   │  • agent user validation  │  │
│  └────────────────────┘   └───────────────────────────┘  │
└──────────────────────────────────────────────────────────┘
```

### New Modules

| Module | Purpose |
|--------|---------|
| `msal/agent_identity.py` | Core `AgentIdentityApplication` class, config, error classes |
| `msal/agent_token_validation.py` | Token claim parsing, facet decoding, validation utilities |

### Relationship to Existing MSAL

`AgentIdentityApplication` internally creates and manages `ConfidentialClientApplication`
instances for the two-step token flow. It shares the same `TokenCache` infrastructure
and follows the same error-result pattern as existing MSAL APIs.

---

## Quick Start

### Prerequisites

1. An Entra ID tenant with Agent ID preview enabled
2. A registered **blueprint** application (confidential client) with credentials
3. A registered **agent identity** (Federated Managed Identity) linked to the blueprint
4. Python 3.7+

### Installation

```bash
pip install msal  # Agent identity support is built into MSAL Python
```

### Basic Usage — Autonomous Agent

```python
import msal

# 1. Configure the agent identity
config = msal.AgentIdentityConfig(
    blueprint_client_id="<BLUEPRINT_CLIENT_ID>",
    agent_identity_client_id="<AGENT_IDENTITY_CLIENT_ID>",
    credential_type="client_secret",  # or "certificate", "managed_identity"
)

# 2. Create the application
app = msal.AgentIdentityApplication(
    config=config,
    client_credential="<BLUEPRINT_CLIENT_SECRET>",
    authority="https://login.microsoftonline.com/<TENANT_ID>",
)

# 3. Acquire a token for the agent
result = app.acquire_token_for_agent(
    scopes=["https://graph.microsoft.com/.default"],
)

if "access_token" in result:
    print("Token acquired for agent!")
    # Use result["access_token"] to call APIs
else:
    print(f"Error: {result.get('error_description')}")
```

### Agent Acting on Behalf of a User (OBO)

```python
# The user_assertion comes from an incoming token (e.g., from a frontend app)
result = app.acquire_token_on_behalf_of_user(
    user_assertion="<USER_JWT_ASSERTION>",
    scopes=["https://graph.microsoft.com/.default"],
)

if "access_token" in result:
    print("Agent OBO token acquired!")
```

### Agent User Flow

```python
result = app.acquire_token_for_agent_user(
    scopes=["https://graph.microsoft.com/.default"],
    agent_user_id="<AGENT_USER_OBJECT_ID>",
    # or agent_username="user@contoso.com"
)

if "access_token" in result:
    print("Agent user token acquired!")
```

### Using Token Cache (Silent Acquisition)

```python
# Try cache first, then fall back to network call
result = app.acquire_token_silent(
    scopes=["https://graph.microsoft.com/.default"],
)

if not result:
    result = app.acquire_token_for_agent(
        scopes=["https://graph.microsoft.com/.default"],
    )
```

### Token Validation

```python
from msal import (
    AgentTokenValidator,
    decode_agent_token_claims,
    is_agent_identity_token,
    is_agent_user_token,
    get_parent_application_id,
)

# Quick checks using helper functions
claims = decode_agent_token_claims(incoming_token)
if is_agent_identity_token(claims):
    parent_app = get_parent_application_id(claims)
    print(f"Agent token from blueprint: {parent_app}")

# Full validation
validator = AgentTokenValidator(
    expected_audience="<YOUR_API_CLIENT_ID>",
    expected_tenant="<YOUR_TENANT_ID>",
)

result = validator.validate_autonomous_agent_token(incoming_token)
if result.is_valid:
    print("Token is valid!")
    print(f"Claims: {result.claims}")
else:
    print(f"Validation warnings: {result.warnings}")
```

---

## API Reference

### `AgentIdentityConfig`

Configuration holder for agent identity flows.

```python
AgentIdentityConfig(
    blueprint_client_id: str,           # Blueprint app registration client ID
    agent_identity_client_id: str,      # Agent identity (FMI) client ID
    credential_type: str = "client_secret",  # "client_secret", "certificate", or "managed_identity"
    authority: str = None,              # Defaults to https://login.microsoftonline.com/common
)
```

### `AgentIdentityApplication`

Main application class for agent identity token flows.

```python
AgentIdentityApplication(
    config: AgentIdentityConfig,
    client_credential: Union[str, dict],       # Secret string or cert dict
    authority: str = None,                      # Override config authority
    token_cache: TokenCache = None,            # Custom token cache
    http_client: object = None,                # Custom HTTP client
    verify: bool = True,                       # SSL verification
    timeout: int = None,                       # HTTP request timeout
    app_name: str = None,                      # App name for telemetry
    app_version: str = None,                   # App version for telemetry
)
```

#### Methods

| Method | Description |
|--------|-------------|
| `acquire_token_for_agent(scopes, claims_challenge=None, force_refresh=False)` | Autonomous two-step flow: blueprint T1 → agent resource token |
| `acquire_token_on_behalf_of_user(user_assertion, scopes, claims_challenge=None)` | OBO flow: uses incoming user assertion |
| `acquire_token_for_agent_user(scopes, agent_user_id=None, agent_username=None, claims_challenge=None)` | Agent user flow with user identity |
| `acquire_token_silent(scopes, force_refresh=False)` | Returns cached token if available, None if cache miss |
| `refresh_agent_token(scopes, claims_challenge=None)` | Force-refreshes from network (bypasses cache) |
| `remove_tokens_for_agent()` | Clears all cached tokens for this agent identity |
| `validate_incoming_token(token)` | Validates an incoming token as an agent identity token |

#### Return Format

All `acquire_token_*` methods return a dict following the existing MSAL convention:

```python
# Success
{
    "access_token": "eyJ...",
    "token_type": "Bearer",
    "expires_in": 3599,
    "scope": "https://graph.microsoft.com/.default",
    # Agent-specific fields:
    "agent_identity_client_id": "<AGENT_ID>",
    "blueprint_client_id": "<BLUEPRINT_ID>",
    "token_source": "identity_provider" | "cache",
}

# Error
{
    "error": "invalid_grant",
    "error_description": "...",
    "correlation_id": "...",
}
```

### `AgentTokenValidator`

Validates agent identity tokens and checks agent-specific claims.

```python
AgentTokenValidator(
    expected_audience: str = None,   # Expected token audience (aud claim)
    expected_tenant: str = None,     # Expected tenant (tid claim)
)
```

| Method | Description |
|--------|-------------|
| `validate_autonomous_agent_token(token)` | Validates token has `idtyp=app`, `xms_act_fct` contains `11` |
| `validate_obo_agent_token(token)` | Validates OBO token has user claims (`scp`, `sub`) plus agent claims |
| `validate_agent_user_token(token)` | Validates agent user token has `xms_sub_fct` containing `13` |
| `validate_incoming_token(token, expected_audience, expected_tenant, max_age_seconds)` | Full validation including audience, tenant, and expiry |

Returns `AgentTokenValidator.ValidationResult`:
```python
class ValidationResult:
    is_valid: bool          # True if all checks pass
    warnings: List[str]     # List of validation warning messages
    claims: dict            # Decoded token claims
```

### Helper Functions

| Function | Description |
|----------|-------------|
| `decode_agent_token_claims(token: str) -> dict` | Decode JWT payload without signature verification |
| `parse_facet_claim(claim_value: str) -> Set[str]` | Parse comma-separated facet claim (e.g., `"11,13"` → `{"11", "13"}`) |
| `is_agent_identity_token(claims: dict) -> bool` | Check if claims indicate an agent identity token (`xms_act_fct` contains `11`) |
| `is_agent_user_token(claims: dict) -> bool` | Check if claims indicate an agent user token (`xms_sub_fct` contains `13`) |
| `get_parent_application_id(claims: dict) -> str` | Extract `xms_par_app_azp` claim (blueprint app ID) |
| `get_identity_relationship(claims: dict) -> Set[str]` | Extract `xms_idrel` facet values |

### Constants

| Constant | Value | Description |
|----------|-------|-------------|
| `AGENT_TOKEN_EXCHANGE_SCOPE` | `"api://AzureADTokenExchange/.default"` | Scope for blueprint T1 token |

### Error Classes

| Class | Parent | Description |
|-------|--------|-------------|
| `AgentIdentityError` | `Exception` | Base error for all agent identity operations |
| `AgentBlueprintError` | `AgentIdentityError` | Blueprint token acquisition failed |
| `AgentTokenExchangeError` | `AgentIdentityError` | Token exchange (T1 → resource) failed |
| `AgentIdentityConfigError` | `AgentIdentityError` | Invalid configuration |

---

## Token Claims Reference

Agent identity tokens include these specialized claims beyond standard Entra ID tokens:

| Claim | Type | Description |
|-------|------|-------------|
| `xms_act_fct` | string | Actor facets — `"11"` = Agent Identity |
| `xms_sub_fct` | string | Subject facets — `"11"` = Agent Identity, `"13"` = Agent ID User |
| `xms_tnt_fct` | string | Tenant facets |
| `xms_par_app_azp` | string | Parent blueprint application client ID |
| `xms_idrel` | string | Identity relationship (e.g., `"1"` = ServicePrincipal, `"2"` = MemberUser) |
| `idtyp` | string | `"app"` for autonomous, absent for delegated |

---

## Credential Types

The blueprint application supports three credential types:

### Client Secret
```python
config = AgentIdentityConfig(
    blueprint_client_id="...",
    agent_identity_client_id="...",
    credential_type="client_secret",
)
app = AgentIdentityApplication(
    config=config,
    client_credential="your-client-secret",
    authority="https://login.microsoftonline.com/<tenant>",
)
```

### Certificate
```python
config = AgentIdentityConfig(
    blueprint_client_id="...",
    agent_identity_client_id="...",
    credential_type="certificate",
)
app = AgentIdentityApplication(
    config=config,
    client_credential={
        "private_key": open("private_key.pem").read(),
        "thumbprint": "<CERT_THUMBPRINT>",
    },
    authority="https://login.microsoftonline.com/<tenant>",
)
```

### Managed Identity (for Azure-hosted agents)
```python
config = AgentIdentityConfig(
    blueprint_client_id="...",
    agent_identity_client_id="...",
    credential_type="managed_identity",
)
# Managed identity credentials are provided by the Azure runtime
app = AgentIdentityApplication(
    config=config,
    client_credential=None,
    authority="https://login.microsoftonline.com/<tenant>",
)
```

---

## Token Cache Behavior

`AgentIdentityApplication` manages two tiers of cached tokens:

1. **Blueprint T1 tokens** — Short-lived tokens scoped to `api://AzureADTokenExchange/.default`,
   keyed by `agent_identity_client_id`. These are used internally and not exposed.

2. **Agent resource tokens** — The final tokens returned to callers, keyed by
   `agent_identity_client_id` + requested scopes.

The cache supports:
- Automatic lookup via `acquire_token_silent()`
- Force refresh via `force_refresh=True`
- Token eviction via `remove_tokens_for_agent()`
- Custom `TokenCache` or `SerializableTokenCache` instances for persistence

### Persistent Cache Example

```python
from msal import SerializableTokenCache

cache = SerializableTokenCache()

# Load from file
if os.path.exists("agent_cache.json"):
    cache.deserialize(open("agent_cache.json").read())

app = AgentIdentityApplication(
    config=config,
    client_credential="secret",
    authority="https://login.microsoftonline.com/<tenant>",
    token_cache=cache,
)

# After token operations, save if changed
if cache.has_state_changed:
    with open("agent_cache.json", "w") as f:
        f.write(cache.serialize())
```

---

## Testing

### Unit Tests

```bash
python -m pytest tests/test_agent_identity.py -v
```

74 unit tests covering: configuration validation, token claim parsing, facet decoding,
token type detection, all three validation flows, application initialization,
token acquisition (with mocked HTTP), cache behavior, and public API exports.

### Integration Tests

Integration tests require real Azure credentials. Set the following environment variables:

```bash
export AGENT_ID_TENANT_ID="<your-tenant>"
export AGENT_ID_BLUEPRINT_CLIENT_ID="<blueprint-app-id>"
export AGENT_ID_AGENT_CLIENT_ID="<agent-identity-id>"
export AGENT_ID_CLIENT_SECRET="<blueprint-secret>"
# Optional for agent user flow:
export AGENT_ID_AGENT_USER_ID="<agent-user-object-id>"
export AGENT_ID_AGENT_USERNAME="<agent-user@contoso.com>"
```

```bash
python -m pytest tests/test_agent_identity_e2e.py -v
```

---

## Backward Compatibility

All agent identity additions are **purely additive**. No existing MSAL classes or
methods were modified. The existing 112 `test_application.py`, `test_token_cache.py`,
and `test_authority.py` tests continue to pass unchanged.
