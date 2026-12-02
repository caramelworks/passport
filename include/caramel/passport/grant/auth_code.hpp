#pragma once
// caramel/passport/grant/auth_code.hpp — Authorization Code Grant

#include <caramel/passport/client.hpp>
#include <caramel/passport/token.hpp>

#include <chrono>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace caramel::passport::grant {

class AuthorizationCodeGrant {
public:
    explicit AuthorizationCodeGrant(
        std::shared_ptr<InMemoryTokenRepository>                tokens,
        std::shared_ptr<InMemoryClientRepository>               clients,
        std::chrono::minutes                                     code_lifetime = std::chrono::minutes{10},
        std::chrono::minutes                                     at_lifetime   = std::chrono::minutes{60},
        std::chrono::minutes                                     rt_lifetime   = std::chrono::minutes{60 * 24 * 30})
        : tokens_(std::move(tokens))
        , clients_(std::move(clients))
        , code_lifetime_(code_lifetime)
        , at_lifetime_(at_lifetime)
        , rt_lifetime_(rt_lifetime) {}

    // Step 1: Create an authorization code for the user.
    // The user has approved the authorization request.
    OAuthAuthCode create_auth_code(int64_t                   client_id,
                                   const std::string        &user_id,
                                   const std::string        &redirect_uri,
                                   std::vector<std::string>  scopes = {}) {
        // Validate client exists
        auto client = clients_->find(client_id);
        if (!client.has_value())
            throw std::runtime_error("unknown client");
        if (!client->supports_grant("authorization_code"))
            throw std::runtime_error("client does not support authorization_code grant");

        OAuthAuthCode code;
        code.code         = detail::random_string(40);
        code.client_id    = client_id;
        code.user_id      = user_id;
        code.redirect_uri = redirect_uri;
        code.scopes       = std::move(scopes);
        code.expires_at   = std::chrono::system_clock::now() + code_lifetime_;

        tokens_->save_auth_code(code);
        return code;
    }

    // Step 2: Exchange authorization code for tokens.
    TokenResult exchange(int64_t            client_id,
                         std::string_view   plain_code,
                         std::string_view   redirect_uri,
                         std::string_view   client_secret = "") {
        // Validate client
        auto client = clients_->find(client_id);
        if (!client.has_value())
            throw std::runtime_error("unknown client");
        if (client->is_confidential && !client_secret.empty())
            if (!client->verify_secret(client_secret))
                throw std::runtime_error("invalid client secret");

        // Validate auth code
        auto code_opt = tokens_->find_auth_code(plain_code);
        if (!code_opt.has_value())
            throw std::runtime_error("unknown authorization code");
        const auto &code = *code_opt;
        if (!code.is_valid())
            throw std::runtime_error("authorization code expired or revoked");
        if (code.client_id != client_id)
            throw std::runtime_error("authorization code was not issued to this client");
        if (code.redirect_uri != redirect_uri)
            throw std::runtime_error("redirect_uri mismatch");

        // Revoke the code immediately (single-use)
        tokens_->revoke_auth_code(plain_code);

        return create_tokens(client_id, code.user_id, code.scopes);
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

    std::shared_ptr<InMemoryTokenRepository>  tokens_;
    std::shared_ptr<InMemoryClientRepository> clients_;
    std::chrono::minutes code_lifetime_;
    std::chrono::minutes at_lifetime_;
    std::chrono::minutes rt_lifetime_;
};

} // namespace caramel::passport::grant
