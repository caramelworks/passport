#pragma once
// caramel/passport/grant/personal_access.hpp — Personal Access Token Grant

#include <caramel/passport/client.hpp>
#include <caramel/passport/token.hpp>

#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace caramel::passport::grant {

class PersonalAccessGrant {
public:
    explicit PersonalAccessGrant(
        std::shared_ptr<InMemoryTokenRepository>                    tokens,
        int64_t                                                      client_id = 0,
        std::optional<std::chrono::minutes>                          lifetime  = std::nullopt)
        : tokens_(std::move(tokens))
        , client_id_(client_id)
        , lifetime_(lifetime) {}

    // Issue a personal access token for the given user.
    TokenResult issue(const std::string        &user_id,
                      const std::string        &name,
                      std::vector<std::string>  scopes = {"*"}) {
        std::string plain_secret = detail::random_string(40);

        OAuthAccessToken tok;
        tok.client_id = client_id_;
        tok.user_id   = user_id;
        tok.name      = name;
        tok.scopes    = std::move(scopes);
        tok.token     = detail::sha256_hex(plain_secret);

        if (lifetime_.has_value())
            tok.expires_at = std::chrono::system_clock::now() + *lifetime_;

        tok = tokens_->save_access(std::move(tok));

        TokenResult result;
        result.access_token       = tok;
        result.plain_access_token = std::to_string(tok.id) + "|" + plain_secret;
        return result;
    }

private:
    std::shared_ptr<InMemoryTokenRepository>    tokens_;
    int64_t                                      client_id_;
    std::optional<std::chrono::minutes>          lifetime_;
};

} // namespace caramel::passport::grant
