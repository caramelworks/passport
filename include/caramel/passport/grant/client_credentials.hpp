#pragma once
// caramel/passport/grant/client_credentials.hpp — Client Credentials Grant

#include <caramel/passport/client.hpp>
#include <caramel/passport/token.hpp>

#include <chrono>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace caramel::passport::grant {

class ClientCredentialsGrant {
public:
    explicit ClientCredentialsGrant(
        std::shared_ptr<InMemoryTokenRepository> tokens,
        std::chrono::minutes                      lifetime = std::chrono::minutes{60})
        : tokens_(std::move(tokens)), lifetime_(lifetime) {}

    // Issue an access token for the given confidential client.
    // Throws std::runtime_error if the client does not support this grant.
    TokenResult issue(const OAuthClient        &client,
                      std::vector<std::string>  scopes = {}) {
        if (!client.supports_grant("client_credentials"))
            throw std::runtime_error("client does not support client_credentials grant");
        if (!client.is_confidential)
            throw std::runtime_error("client_credentials requires a confidential client");

        return create_token(client.id, /*user_id=*/"", scopes);
    }

private:
    TokenResult create_token(int64_t client_id, std::string user_id,
                             std::vector<std::string> scopes) {
        std::string plain_secret = detail::random_string(40);

        OAuthAccessToken tok;
        tok.client_id = client_id;
        tok.user_id   = std::move(user_id);
        tok.scopes    = std::move(scopes);
        tok.token     = detail::sha256_hex(plain_secret);
        tok.expires_at = std::chrono::system_clock::now() + lifetime_;

        tok = tokens_->save_access(std::move(tok));

        std::string plain = std::to_string(tok.id) + "|" + plain_secret;

        TokenResult result;
        result.access_token       = tok;
        result.plain_access_token = plain;
        return result;
    }

    std::shared_ptr<InMemoryTokenRepository> tokens_;
    std::chrono::minutes lifetime_;
};

} // namespace caramel::passport::grant
