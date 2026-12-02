// tests/passport.cpp — Passport unit tests (~45 assertions)
#include <caramel/passport/passport.hpp>

#include <cassert>
#include <chrono>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <vector>

using namespace caramel::passport;
using namespace caramel::passport::grant;

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------
static int g_pass = 0;
static int g_fail = 0;

#define CHECK(expr)                                                   \
    do {                                                              \
        if (!(expr)) {                                                \
            std::cerr << "FAIL [" << __LINE__ << "]: " #expr "\n";   \
            ++g_fail;                                                 \
        } else {                                                      \
            ++g_pass;                                                 \
        }                                                             \
    } while (false)

// ---------------------------------------------------------------------------
// 1. OAuthClient — creation, secret verification
// ---------------------------------------------------------------------------
void test_client_creation() {
    std::cout << "--- client creation\n";

    auto [client, plain] = OAuthClient::make("My App", "https://example.com/callback");

    CHECK(!plain.empty());
    CHECK(plain.size() == 40);
    CHECK(client.name == "My App");
    CHECK(client.redirect_uri == "https://example.com/callback");
    CHECK(client.is_confidential == true);
    CHECK(!client.secret.empty());
    CHECK(client.secret.size() == 64);  // SHA-256 hex

    // Verify secret
    CHECK(client.verify_secret(plain));
    CHECK(!client.verify_secret("wrong_secret"));
}

// ---------------------------------------------------------------------------
// 2. InMemoryClientRepository — CRUD
// ---------------------------------------------------------------------------
void test_client_repository() {
    std::cout << "--- client repository\n";

    InMemoryClientRepository repo;

    auto [c, _plain] = OAuthClient::make("Test Client", "https://test.com/");
    auto saved = repo.save(c);
    CHECK(saved.id != 0);
    CHECK(saved.name == "Test Client");

    auto found = repo.find(saved.id);
    CHECK(found.has_value());
    CHECK(found->id == saved.id);

    // Revoke
    repo.revoke(saved.id);
    CHECK(!repo.find(saved.id).has_value());
}

// ---------------------------------------------------------------------------
// 3. OAuthAccessToken — scope checking
// ---------------------------------------------------------------------------
void test_token_scopes() {
    std::cout << "--- token scopes\n";

    OAuthAccessToken tok;
    tok.scopes = {"read", "write"};

    CHECK(tok.has_scope("read"));
    CHECK(tok.has_scope("write"));
    CHECK(!tok.has_scope("delete"));

    CHECK(tok.has_all_scopes({"read", "write"}));
    CHECK(!tok.has_all_scopes({"read", "delete"}));

    CHECK(tok.has_any_scope({"delete", "read"}));
    CHECK(!tok.has_any_scope({"delete", "admin"}));

    // Wildcard
    OAuthAccessToken wild;
    wild.scopes = {"*"};
    CHECK(wild.has_scope("anything"));
    CHECK(wild.has_scope("read"));
}

// ---------------------------------------------------------------------------
// 4. OAuthAccessToken — expiry
// ---------------------------------------------------------------------------
void test_token_expiry() {
    std::cout << "--- token expiry\n";

    OAuthAccessToken tok;

    // No expiry → valid
    CHECK(!tok.is_expired());
    CHECK(tok.is_valid());

    // Past expiry
    tok.expires_at = std::chrono::system_clock::now() - std::chrono::hours(1);
    CHECK(tok.is_expired());
    CHECK(!tok.is_valid());

    // Future expiry
    tok.expires_at = std::chrono::system_clock::now() + std::chrono::hours(24);
    CHECK(!tok.is_expired());
    CHECK(tok.is_valid());

    // Revoked
    tok.expires_at = std::nullopt;
    tok.revoked = true;
    CHECK(!tok.is_valid());
}

// ---------------------------------------------------------------------------
// 5. InMemoryTokenRepository — access token CRUD
// ---------------------------------------------------------------------------
void test_token_repository() {
    std::cout << "--- token repository\n";

    auto repo = std::make_shared<InMemoryTokenRepository>();

    std::string plain_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    OAuthAccessToken tok;
    tok.client_id = 1;
    tok.user_id   = "42";
    tok.scopes    = {"read"};
    tok.token     = OAuthAccessToken::hash_token(plain_secret);

    auto saved = repo->save_access(tok);
    CHECK(saved.id != 0);

    auto found = repo->find_access_by_hash(OAuthAccessToken::hash_token(plain_secret));
    CHECK(found.has_value());
    CHECK(found->user_id == "42");

    auto not_found = repo->find_access_by_hash("not_a_real_hash");
    CHECK(!not_found.has_value());

    // Revoke
    repo->revoke_access(saved.id);
    // The revoked flag is set; find_access_by_hash still returns it (not filtered by validity)
    auto after_revoke = repo->find_access_by_hash(OAuthAccessToken::hash_token(plain_secret));
    CHECK(after_revoke.has_value());
    CHECK(after_revoke->revoked == true);
    CHECK(!after_revoke->is_valid());
}

// ---------------------------------------------------------------------------
// 6. ClientCredentialsGrant — basic flow
// ---------------------------------------------------------------------------
void test_client_credentials_grant() {
    std::cout << "--- client_credentials grant\n";

    auto tokens  = std::make_shared<InMemoryTokenRepository>();
    auto clients = std::make_shared<InMemoryClientRepository>();

    auto [client, _] = OAuthClient::make("Server App", "");
    client = clients->save(client);

    ClientCredentialsGrant grant(tokens);
    auto result = grant.issue(client, {"read"});

    CHECK(!result.plain_access_token.empty());
    CHECK(result.plain_access_token.find('|') != std::string::npos);
    CHECK(!result.refresh_token.has_value()); // no refresh token for CC grant
    CHECK(result.access_token.client_id == client.id);
    CHECK(result.access_token.user_id.empty()); // no user
    CHECK(result.access_token.has_scope("read"));
    CHECK(result.access_token.expires_at.has_value());

    // The token was stored
    auto parsed = OAuthAccessToken::parse(result.plain_access_token);
    CHECK(parsed.has_value());
    auto hash = OAuthAccessToken::hash_token(parsed->second);
    auto found = tokens->find_access_by_hash(hash);
    CHECK(found.has_value());
}

// ---------------------------------------------------------------------------
// 7. PasswordGrant — valid credentials
// ---------------------------------------------------------------------------
void test_password_grant() {
    std::cout << "--- password grant\n";

    auto tokens = std::make_shared<InMemoryTokenRepository>();

    auto [client, _] = OAuthClient::make("Mobile App", "");

    PasswordGrant grant(tokens, [](const std::string &user, const std::string &pass) {
        if (user == "alice@example.com" && pass == "secret")
            return std::optional<std::string>{"user-1"};
        return std::optional<std::string>{std::nullopt};
    });

    auto result = grant.issue(client, "alice@example.com", "secret", {"read", "write"});

    CHECK(!result.plain_access_token.empty());
    CHECK(result.refresh_token.has_value());
    CHECK(result.plain_refresh_token.has_value());
    CHECK(result.access_token.user_id == "user-1");
    CHECK(result.access_token.has_scope("read"));
    CHECK(result.access_token.has_scope("write"));

    // Invalid credentials → exception
    bool threw = false;
    try {
        grant.issue(client, "alice@example.com", "wrong", {"read"});
    } catch (const std::runtime_error &) {
        threw = true;
    }
    CHECK(threw);
}

// ---------------------------------------------------------------------------
// 8. PersonalAccessGrant
// ---------------------------------------------------------------------------
void test_personal_access_grant() {
    std::cout << "--- personal_access grant\n";

    auto tokens = std::make_shared<InMemoryTokenRepository>();
    PersonalAccessGrant grant(tokens, /*client_id=*/0);

    auto result = grant.issue("user-99", "My CLI Token", {"read"});

    CHECK(!result.plain_access_token.empty());
    CHECK(!result.refresh_token.has_value()); // no refresh token
    CHECK(result.access_token.user_id == "user-99");
    CHECK(result.access_token.name == "My CLI Token");
    CHECK(result.access_token.has_scope("read"));
    CHECK(!result.access_token.expires_at.has_value()); // no expiry by default

    // With expiry
    PersonalAccessGrant grant2(tokens, 0, std::chrono::minutes{60});
    auto result2 = grant2.issue("user-1", "Temp Token", {"*"});
    CHECK(result2.access_token.expires_at.has_value());
    CHECK(!result2.access_token.is_expired()); // should be valid now
}

// ---------------------------------------------------------------------------
// 9. AuthorizationCodeGrant — full flow
// ---------------------------------------------------------------------------
void test_auth_code_grant() {
    std::cout << "--- authorization_code grant\n";

    auto tokens  = std::make_shared<InMemoryTokenRepository>();
    auto clients = std::make_shared<InMemoryClientRepository>();

    auto [client, plain_secret] = OAuthClient::make("Web App", "https://app.example.com/callback");
    client = clients->save(client);

    AuthorizationCodeGrant grant(tokens, clients);

    // Step 1: Create auth code
    auto code = grant.create_auth_code(client.id, "user-42",
                                        "https://app.example.com/callback",
                                        {"read", "write"});
    CHECK(!code.code.empty());
    CHECK(code.client_id == client.id);
    CHECK(code.user_id == "user-42");
    CHECK(code.is_valid());

    // Step 2: Exchange for tokens
    auto result = grant.exchange(client.id, code.code,
                                  "https://app.example.com/callback");

    CHECK(!result.plain_access_token.empty());
    CHECK(result.refresh_token.has_value());
    CHECK(result.access_token.user_id == "user-42");
    CHECK(result.access_token.has_scope("read"));

    // Code is now revoked — cannot exchange again
    bool threw = false;
    try {
        grant.exchange(client.id, code.code, "https://app.example.com/callback");
    } catch (const std::runtime_error &) {
        threw = true;
    }
    CHECK(threw);
}

// ---------------------------------------------------------------------------
// 10. RefreshTokenGrant
// ---------------------------------------------------------------------------
void test_refresh_token_grant() {
    std::cout << "--- refresh_token grant\n";

    auto tokens = std::make_shared<InMemoryTokenRepository>();

    // First, issue via password grant
    auto [client, _] = OAuthClient::make("App", "");
    PasswordGrant pg(tokens, [](const std::string &, const std::string &) {
        return std::optional<std::string>{"user-5"};
    });
    auto first = pg.issue(client, "u", "p", {"read"});

    std::string old_at = first.plain_access_token;
    std::string old_rt = *first.plain_refresh_token;

    // Refresh
    RefreshTokenGrant rg(tokens);
    auto refreshed = rg.refresh(old_rt);

    CHECK(!refreshed.plain_access_token.empty());
    CHECK(refreshed.plain_access_token != old_at); // new token
    CHECK(refreshed.plain_refresh_token.has_value());
    CHECK(*refreshed.plain_refresh_token != old_rt); // new refresh token
    CHECK(refreshed.access_token.user_id == "user-5");

    // Old refresh token is now revoked → cannot refresh again
    bool threw = false;
    try {
        rg.refresh(old_rt);
    } catch (const std::runtime_error &) {
        threw = true;
    }
    CHECK(threw);
}

// ---------------------------------------------------------------------------
// 11. ScopeManager
// ---------------------------------------------------------------------------
void test_scope_manager() {
    std::cout << "--- scope manager\n";

    ScopeManager mgr;
    mgr.define("read",   "Read access");
    mgr.define("write",  "Write access");
    mgr.define("delete", "Delete access");

    CHECK(mgr.count() == 3);
    CHECK(mgr.has("read"));
    CHECK(mgr.has("write"));
    CHECK(!mgr.has("admin"));

    auto s = mgr.find("read");
    CHECK(s.has_value());
    CHECK(s->description == "Read access");

    // Validation
    auto unknowns = mgr.validate({"read", "write"});
    CHECK(unknowns.empty());

    auto bad = mgr.validate({"read", "admin"});
    CHECK(bad.size() == 1);
    CHECK(bad[0] == "admin");
}

// ---------------------------------------------------------------------------
// 12. CheckScopes middleware
// ---------------------------------------------------------------------------
void test_check_scopes() {
    std::cout << "--- CheckScopes middleware\n";

    auto tokens = std::make_shared<InMemoryTokenRepository>();
    PersonalAccessGrant grant(tokens, 0);
    auto result = grant.issue("user-1", "tok", {"read", "write"});

    // Resolver: look up the token from the plain-text token
    auto resolver = [&]() -> std::optional<OAuthAccessToken> {
        auto parsed = OAuthAccessToken::parse(result.plain_access_token);
        if (!parsed) return std::nullopt;
        return tokens->find_access_by_hash(OAuthAccessToken::hash_token(parsed->second));
    };

    caramel::Request req;
    caramel::Response ok_resp;
    ok_resp.status = 200;

    // All required scopes present → passes
    CheckScopes mw_ok({"read", "write"}, resolver);
    bool next_called = false;
    auto resp = mw_ok.handle(req, [&](const caramel::Request &) {
        next_called = true;
        return ok_resp;
    });
    CHECK(next_called);
    CHECK(resp.status == 200);

    // Missing scope → ScopeException
    CheckScopes mw_fail({"read", "delete"}, resolver);
    bool threw = false;
    try {
        mw_fail.handle(req, [&](const caramel::Request &) { return ok_resp; });
    } catch (const ScopeException &e) {
        threw = true;
        CHECK(e.status() == 403);
    }
    CHECK(threw);
}

// ---------------------------------------------------------------------------
// 13. CheckForAnyScope middleware
// ---------------------------------------------------------------------------
void test_check_for_any_scope() {
    std::cout << "--- CheckForAnyScope middleware\n";

    auto tokens = std::make_shared<InMemoryTokenRepository>();
    PersonalAccessGrant grant(tokens, 0);
    auto result = grant.issue("user-1", "tok", {"read"});

    auto resolver = [&]() -> std::optional<OAuthAccessToken> {
        auto parsed = OAuthAccessToken::parse(result.plain_access_token);
        if (!parsed) return std::nullopt;
        return tokens->find_access_by_hash(OAuthAccessToken::hash_token(parsed->second));
    };

    caramel::Request req;
    caramel::Response ok_resp;
    ok_resp.status = 200;

    // Has "read" → satisfies any of {"read", "write"}
    CheckForAnyScope mw_ok({"read", "write"}, resolver);
    bool next_called = false;
    mw_ok.handle(req, [&](const caramel::Request &) {
        next_called = true;
        return ok_resp;
    });
    CHECK(next_called);

    // Has neither "admin" nor "superuser" → throws
    CheckForAnyScope mw_fail({"admin", "superuser"}, resolver);
    bool threw = false;
    try {
        mw_fail.handle(req, [&](const caramel::Request &) { return ok_resp; });
    } catch (const ScopeException &e) {
        threw = true;
        CHECK(e.status() == 403);
    }
    CHECK(threw);
}

// ---------------------------------------------------------------------------
// 14. resolve_bearer_token helper
// ---------------------------------------------------------------------------
void test_bearer_resolution() {
    std::cout << "--- bearer token resolution\n";

    auto tokens = std::make_shared<InMemoryTokenRepository>();
    PersonalAccessGrant grant(tokens, 0);
    auto result = grant.issue("user-7", "tok", {"read"});

    // Valid bearer header
    caramel::Request req;
    req.headers["authorization"] = "Bearer " + result.plain_access_token;

    auto tok = resolve_bearer_token(req, *tokens);
    CHECK(tok.has_value());
    CHECK(tok->user_id == "user-7");

    // No auth header
    caramel::Request req2;
    CHECK(!resolve_bearer_token(req2, *tokens).has_value());

    // Wrong secret
    caramel::Request req3;
    req3.headers["authorization"] = "Bearer 1|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    CHECK(!resolve_bearer_token(req3, *tokens).has_value());
}

// ---------------------------------------------------------------------------
// 15. Config defaults
// ---------------------------------------------------------------------------
void test_config_defaults() {
    std::cout << "--- config defaults\n";

    auto cfg = default_config();
    CHECK(!cfg.guard.empty());
    CHECK(cfg.guard == "api");
    CHECK(cfg.scopes.size() >= 2);
    CHECK(cfg.access_token_expires_in.count() == 60);
    CHECK(cfg.authorization_code_expires_in.count() == 10);
    CHECK(cfg.enable_authorization_code);
    CHECK(cfg.enable_client_credentials);
    CHECK(cfg.enable_password);
    CHECK(cfg.enable_refresh_token);
    CHECK(cfg.enable_personal_access);
}

// ---------------------------------------------------------------------------
// 16. OAuthClient — grant type support
// ---------------------------------------------------------------------------
void test_client_grant_types() {
    std::cout << "--- client grant types\n";

    OAuthClient client;

    // Empty grant_types → all grants supported
    CHECK(client.supports_grant("authorization_code"));
    CHECK(client.supports_grant("client_credentials"));
    CHECK(client.supports_grant("password"));

    // Restricted to specific grants
    client.grant_types = {"authorization_code", "refresh_token"};
    CHECK(client.supports_grant("authorization_code"));
    CHECK(client.supports_grant("refresh_token"));
    CHECK(!client.supports_grant("client_credentials"));
    CHECK(!client.supports_grant("password"));
}

// ---------------------------------------------------------------------------
// 17. TokenResult — bearer_header
// ---------------------------------------------------------------------------
void test_token_result_bearer() {
    std::cout << "--- TokenResult bearer_header\n";

    TokenResult result;
    result.plain_access_token = "5|mysecrettoken";
    CHECK(result.bearer_header() == "Bearer 5|mysecrettoken");
    CHECK(result.token_type == "Bearer");
}

// ---------------------------------------------------------------------------
// 18. OAuthAuthCode — expiry
// ---------------------------------------------------------------------------
void test_auth_code_expiry() {
    std::cout << "--- auth code expiry\n";

    OAuthAuthCode code;
    code.code = "testcode";
    code.client_id = 1;
    code.user_id = "user-1";
    code.expires_at = std::chrono::system_clock::now() + std::chrono::minutes{10};

    CHECK(code.is_valid());
    CHECK(!code.is_expired());

    code.expires_at = std::chrono::system_clock::now() - std::chrono::minutes{1};
    CHECK(code.is_expired());
    CHECK(!code.is_valid());

    code.expires_at = std::chrono::system_clock::now() + std::chrono::minutes{10};
    code.revoked = true;
    CHECK(!code.is_valid());
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
int main() {
    std::cout << "=== Passport Unit Tests ===\n";

    test_client_creation();
    test_client_repository();
    test_token_scopes();
    test_token_expiry();
    test_token_repository();
    test_client_credentials_grant();
    test_password_grant();
    test_personal_access_grant();
    test_auth_code_grant();
    test_refresh_token_grant();
    test_scope_manager();
    test_check_scopes();
    test_check_for_any_scope();
    test_bearer_resolution();
    test_config_defaults();
    test_client_grant_types();
    test_token_result_bearer();
    test_auth_code_expiry();

    std::cout << "\nResults: " << g_pass << " passed, " << g_fail << " failed\n";
    return (g_fail == 0) ? 0 : 1;
}
