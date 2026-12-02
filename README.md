# Caramel Passport

Full OAuth2 server for the Caramel C++ web framework — a C++ port of Laravel Passport.

## Install

```bash
caramel install passport
```

## Quick Start

```cpp
#include <caramel/passport/passport.hpp>
using namespace caramel::passport;
using namespace caramel::passport::grant;

// --- Setup repositories ---
auto clients = std::make_shared<InMemoryClientRepository>();
auto tokens  = std::make_shared<InMemoryTokenRepository>();

// --- Create an OAuth client ---
auto [client, plain_secret] = OAuthClient::make("My App", "https://app.example.com/callback");
client = clients->save(client);
// Store plain_secret securely — shown only once

// --- Client Credentials Grant ---
ClientCredentialsGrant cc_grant(tokens);
auto result = cc_grant.issue(client, {"read", "write"});
// result.plain_access_token = "1|<40-char secret>"

// --- Password Grant ---
PasswordGrant pw_grant(tokens, [](const std::string &user, const std::string &pass) {
    // Verify credentials against your user model
    if (user == "alice" && pass == "secret")
        return std::optional<std::string>{"user-1"};
    return std::optional<std::string>{};
});
auto pw_result = pw_grant.issue(client, "alice", "secret", {"read"});

// --- Personal Access Tokens ---
PersonalAccessGrant pa_grant(tokens);
auto pa_result = pa_grant.issue("user-1", "My CLI Key", {"read", "write"});

// --- Authorization Code Grant ---
AuthorizationCodeGrant ac_grant(tokens, clients);
// Step 1: Create auth code (after user approves)
auto code = ac_grant.create_auth_code(client.id, "user-1",
                                       "https://app.example.com/callback",
                                       {"read"});
// Step 2: Exchange code for tokens
auto ac_result = ac_grant.exchange(client.id, code.code,
                                    "https://app.example.com/callback");

// --- Refresh Token Grant ---
RefreshTokenGrant rt_grant(tokens);
auto refreshed = rt_grant.refresh(*pw_result.plain_refresh_token);

// --- Scope Middleware ---
TokenResolver resolver = [&]() -> std::optional<OAuthAccessToken> {
    return resolve_bearer_token(request, *tokens);
};
CheckScopes check_read_write({"read", "write"}, resolver);
CheckForAnyScope check_any({"read", "write"}, resolver);
```

## Scopes

```cpp
ScopeManager scopes;
scopes.define("read",  "Read access to resources");
scopes.define("write", "Write access to resources");

// Validate requested scopes
auto unknown = scopes.validate({"read", "admin"});
// unknown = ["admin"]
```

## Config

Publish with: `caramel vendor:publish --tag=passport-config`

The default config is in `include/caramel/passport/config.hpp`.

## Routes

Passport registers the following OAuth2 endpoints:

| Method | URI | Description |
|--------|-----|-------------|
| POST | `/oauth/token` | Issue access token |
| POST | `/oauth/clients` | Create client |
| DELETE | `/oauth/tokens/{id}` | Revoke token |

## Migrations

Run: `caramel migrate`

Tables created:
- `oauth_clients`
- `oauth_access_tokens`
- `oauth_refresh_tokens`
- `oauth_auth_codes`
