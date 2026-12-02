#pragma once
// caramel/passport/grant/password.hpp — Resource Owner Password Credentials Grant

#include <caramel/passport/client.hpp>
#include <caramel/passport/token.hpp>

#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace caramel::passport::grant {

// Callback signature: given (username, password) → optional<user_id>.
// Return nullopt to signal invalid credentials.
using PasswordVerifier =
    std::function<std::optional<std::string>(const std::string &username,
                                             const std::string &password)>;

class PasswordGrant {
public:
    explicit PasswordGrant(
        std::shared_ptr<InMemoryTokenRepository> tokens,
        PasswordVerifier                          verifier,
        std::chrono::minutes                      at_lifetime = std::chrono::minutes{60},
        std::chrono::minutes                      rt_lifetime = std::chrono::minutes{60 * 24 * 30})
        : tokens_(std::move(tokens))
        , verifier_(std::move(verifier))
        , at_lifetime_(at_lifetime)
        , rt_lifetime_(rt_lifetime) {}

    TokenResult issue(const OAuthClient        &client,
                      const std::string        &username,
                      const std::string        &password,
                      std::vector<std::string>  scopes = {}) {
        if (!client.supports_grant("password"))
            throw std::runtime_error("client does not support password grant");

        auto uid = verifier_(username, password);
        if (!uid.has_value())
            throw std::runtime_error("invalid credentials");

        return create_tokens(client.id, *uid, std::move(scopes));
    }

private:
    TokenResult create_tokens(int64_t client_id, std::string user_id,
                              std::vector<std::string> scopes) {
        // Access token
        std::string at_secret = detail::random_string(40);
        OAuthAccessToken at;
        at.client_id = client_id;
        at.user_id   = user_id;
        at.scopes    = scopes;
        at.token     = detail::sha256_hex(at_secret);
        at.expires_at = std::chrono::system_clock::now() + at_lifetime_;
        at = tokens_->save_access(std::move(at));

        // Refresh token
        std::string rt_secret = detail::random_string(40);
        OAuthRefreshToken rt;
        rt.access_token_id = at.id;
        rt.token           = detail::sha256_hex(rt_secret);
        rt.expires_at      = std::chrono::system_clock::now() + rt_lifetime_;
        rt = tokens_->save_refresh(std::move(rt));

        TokenResult result;
        result.access_token        = at;
        result.plain_access_token  = std::to_string(at.id) + "|" + at_secret;
        result.refresh_token       = rt;
        result.plain_refresh_token = std::to_string(rt.id) + "|" + rt_secret;
        return result;
    }

    std::shared_ptr<InMemoryTokenRepository> tokens_;
    PasswordVerifier                          verifier_;
    std::chrono::minutes                      at_lifetime_;
    std::chrono::minutes                      rt_lifetime_;
};

} // namespace caramel::passport::grant
