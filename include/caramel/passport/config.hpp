#pragma once
// caramel/passport/config.hpp — Passport OAuth2 configuration

#include <chrono>
#include <optional>
#include <string>
#include <vector>

namespace caramel::passport {

struct PassportConfig {
    // Guard that Passport authenticates with
    std::string guard = "api";

    // RSA private key path (for JWT signing in production).
    // Empty = use HMAC with app_key (simpler, suitable for single-server).
    std::string private_key;
    std::string public_key;

    // Shared signing secret (used when private_key is empty)
    std::string app_key = "passport-default-key";

    // Personal Access Token lifetime (optional — no expiry by default)
    std::optional<std::chrono::minutes> personal_access_token_expires_in;

    // Authorization Code lifetime
    std::chrono::minutes authorization_code_expires_in{10};

    // Access Token lifetime
    std::chrono::minutes access_token_expires_in{60};

    // Refresh Token lifetime
    std::chrono::minutes refresh_token_expires_in{60 * 24 * 30}; // 30 days

    // Which grant types are enabled
    bool enable_authorization_code = true;
    bool enable_client_credentials = true;
    bool enable_password           = true;
    bool enable_refresh_token      = true;
    bool enable_personal_access    = true;

    // Scopes registered with the application
    std::vector<std::string> scopes;
};

inline PassportConfig default_config() {
    PassportConfig cfg;
    cfg.scopes = {"read", "write"};
    return cfg;
}

} // namespace caramel::passport
