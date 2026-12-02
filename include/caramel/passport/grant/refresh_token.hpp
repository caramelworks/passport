#pragma once
// caramel/passport/grant/refresh_token.hpp — Refresh Token Grant

#include <caramel/passport/client.hpp>
#include <caramel/passport/token.hpp>

#include <chrono>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace caramel::passport::grant {

class RefreshTokenGrant {
public:
    explicit RefreshTokenGrant(
        std::shared_ptr<InMemoryTokenRepository> tokens,
        std::chrono::minutes                      at_lifetime = std::chrono::minutes{60},
        std::chrono::minutes                      rt_lifetime = std::chrono::minutes{60 * 24 * 30})
        : tokens_(std::move(tokens))
        , at_lifetime_(at_lifetime)
        , rt_lifetime_(rt_lifetime) {}

    // Exchange a plain-text refresh token for a new pair of tokens.
    // The old access + refresh tokens are revoked.
    TokenResult refresh(std::string_view         plain_refresh_token,
                        std::vector<std::string>  scopes = {}) {
        // Parse "id|secret"
        auto sep = plain_refresh_token.find('|');
        if (sep == std::string_view::npos || sep == 0 || sep == plain_refresh_token.size() - 1)
            throw std::runtime_error("malformed refresh token");

        std::string id_str(plain_refresh_token.substr(0, sep));
        std::string secret(plain_refresh_token.substr(sep + 1));
        int64_t rt_id = std::stoll(id_str);

        // Find refresh token
        auto rt_it = tokens_->refresh_tokens().find(rt_id);
        if (rt_it == tokens_->refresh_tokens().end())
            throw std::runtime_error("unknown refresh token");
        const auto &rt = rt_it->second;

        // Verify hash
        if (detail::sha256_hex(secret) != rt.token)
            throw std::runtime_error("invalid refresh token");
        if (!rt.is_valid())
            throw std::runtime_error("refresh token expired or revoked");

        // Retrieve the original access token to copy client/user/scopes
        auto at_opt = tokens_->find_access(rt.access_token_id);
        if (!at_opt.has_value())
            throw std::runtime_error("original access token not found");

        const auto &old_at = *at_opt;
        // If no scopes specified, keep existing scopes
        std::vector<std::string> new_scopes = scopes.empty() ? old_at.scopes : scopes;

        // Revoke old tokens
        tokens_->revoke_access(old_at.id);
        tokens_->revoke_refresh(rt_id);

        // Issue new tokens
        std::string new_at_secret = detail::random_string(40);
        OAuthAccessToken new_at;
        new_at.client_id = old_at.client_id;
        new_at.user_id   = old_at.user_id;
        new_at.scopes    = new_scopes;
        new_at.token     = detail::sha256_hex(new_at_secret);
        new_at.expires_at = std::chrono::system_clock::now() + at_lifetime_;
        new_at = tokens_->save_access(std::move(new_at));

        std::string new_rt_secret = detail::random_string(40);
        OAuthRefreshToken new_rt;
        new_rt.access_token_id = new_at.id;
        new_rt.token           = detail::sha256_hex(new_rt_secret);
        new_rt.expires_at      = std::chrono::system_clock::now() + rt_lifetime_;
        new_rt = tokens_->save_refresh(std::move(new_rt));

        TokenResult result;
        result.access_token        = new_at;
        result.plain_access_token  = std::to_string(new_at.id) + "|" + new_at_secret;
        result.refresh_token       = new_rt;
        result.plain_refresh_token = std::to_string(new_rt.id) + "|" + new_rt_secret;
        return result;
    }

private:
    std::shared_ptr<InMemoryTokenRepository> tokens_;
    std::chrono::minutes at_lifetime_;
    std::chrono::minutes rt_lifetime_;
};

} // namespace caramel::passport::grant
