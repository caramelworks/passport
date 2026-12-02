# Caramel Passport

C++ port of Laravel Passport — full OAuth2 server implementation.

## Overview
Passport provides a complete OAuth2 server: authorization codes, client credentials,
personal access tokens, refresh tokens, scopes, and token management.

## Dependencies
- `caramel::auth`, `caramel::encryption`, `caramel::hashing`
- `caramel::database` (models, migrations)
- `caramel::http`, `caramel::routing`, `caramel::session`
- OpenSSL (RSA key generation, JWT signing)

## Components
1. **oauth_server** — Authorization server, token endpoint, authorize endpoint
2. **token_repository** — Token storage, lookup, revocation
3. **client_model** — OAuth clients CRUD
4. **grant_types** — AuthCode, ClientCredentials, Password, RefreshToken, PersonalAccess
5. **scopes** — Scope definition, validation, middleware
6. **middleware** — CheckScopes, CheckForAnyScope, token validation
7. **routes** — /oauth/authorize, /oauth/token, /oauth/clients, etc.
8. **config** — Key paths, token lifetimes, grant settings
9. **migrations** — oauth_clients, oauth_access_tokens, oauth_refresh_tokens, etc.
10. **tests** — Full coverage

## File Structure
```
include/caramel/passport/
  passport.hpp
  client.hpp
  token.hpp
  token_repository.hpp
  grant/              (auth_code, client_credentials, password, refresh, personal)
  scope.hpp
  middleware.hpp
  controllers.hpp
  service_provider.hpp
  config.hpp

tests/passport.cpp → passport_unit
```

## Test Plan (~40 assertions)
- Client creation and secrets
- Each grant type flow
- Token issuance and validation
- Scope checking
- Token refresh and revocation
- Middleware scope enforcement
