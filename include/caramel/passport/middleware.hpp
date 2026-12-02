#pragma once
// caramel/passport/middleware.hpp — Passport scope-checking middleware

#include <caramel/passport/token.hpp>
#include <caramel/http.hpp>

#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace caramel::passport {

// ---------------------------------------------------------------------------
// ScopeException — thrown when a required scope is missing
// ---------------------------------------------------------------------------
class ScopeException : public caramel::HttpException {
public:
    explicit ScopeException(std::string msg = "Insufficient scope")
        : caramel::HttpException(403, std::move(msg)) {}
};

// ---------------------------------------------------------------------------
// Token resolver callback type
// ---------------------------------------------------------------------------
using TokenResolver = std::function<std::optional<OAuthAccessToken>()>;

// ---------------------------------------------------------------------------
// CheckScopes — requires ALL listed scopes
// ---------------------------------------------------------------------------
class CheckScopes {
public:
    CheckScopes(std::vector<std::string> required_scopes, TokenResolver resolver)
        : required_(std::move(required_scopes))
        , resolver_(std::move(resolver)) {}

    caramel::Response handle(const caramel::Request         &req,
                             std::function<caramel::Response(const caramel::Request &)> next) {
        auto tok = resolver_();
        if (!tok.has_value())
            throw ScopeException("No valid token");

        for (const auto &s : required_) {
            if (!tok->has_scope(s))
                throw ScopeException("Missing scope: " + s);
        }
        return next(req);
    }

private:
    std::vector<std::string> required_;
    TokenResolver            resolver_;
};

// ---------------------------------------------------------------------------
// CheckForAnyScope — requires AT LEAST ONE of the listed scopes
// ---------------------------------------------------------------------------
class CheckForAnyScope {
public:
    CheckForAnyScope(std::vector<std::string> any_of, TokenResolver resolver)
        : any_of_(std::move(any_of))
        , resolver_(std::move(resolver)) {}

    caramel::Response handle(const caramel::Request         &req,
                             std::function<caramel::Response(const caramel::Request &)> next) {
        auto tok = resolver_();
        if (!tok.has_value())
            throw ScopeException("No valid token");

        if (!tok->has_any_scope(any_of_))
            throw ScopeException("Missing required scope");

        return next(req);
    }

private:
    std::vector<std::string> any_of_;
    TokenResolver            resolver_;
};

// ---------------------------------------------------------------------------
// Token validation helpers
// ---------------------------------------------------------------------------

// Resolve a token from an Authorization: Bearer header.
// Returns the validated OAuthAccessToken if found and valid, nullopt otherwise.
inline std::optional<OAuthAccessToken>
resolve_bearer_token(const caramel::Request                   &req,
                     const InMemoryTokenRepository             &repo) {
    auto auth_it = req.headers.find("authorization");
    if (auth_it == req.headers.end()) return std::nullopt;
    const std::string &auth = auth_it->second;
    if (auth.size() <= 7 || auth.substr(0, 7) != "Bearer ") return std::nullopt;

    std::string plain = auth.substr(7);
    auto parsed = OAuthAccessToken::parse(plain);
    if (!parsed) return std::nullopt;

    const auto &[id_str, secret] = *parsed;
    std::string hash = OAuthAccessToken::hash_token(secret);

    auto tok = repo.find_access_by_hash(hash);
    if (!tok.has_value()) return std::nullopt;
    if (!tok->is_valid()) return std::nullopt;

    return tok;
}

} // namespace caramel::passport
