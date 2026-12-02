#pragma once
// caramel/passport/token.hpp — Access token, refresh token, auth code models + repositories

#include <caramel/passport/client.hpp>  // brings in detail:: helpers

#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace caramel::passport {

// ---------------------------------------------------------------------------
// OAuthAccessToken
// ---------------------------------------------------------------------------
struct OAuthAccessToken {
    int64_t     id         = 0;
    int64_t     client_id  = 0;
    std::string user_id;         // empty for client_credentials
    std::string name;            // label (personal access tokens)
    std::string token;           // SHA-256 hex of the plain-text token
    std::vector<std::string> scopes;
    bool        revoked    = false;
    std::optional<std::chrono::system_clock::time_point> expires_at;
    std::chrono::system_clock::time_point created_at = std::chrono::system_clock::now();

    // ---- scope helpers ---------------------------------------------------

    bool has_scope(std::string_view scope) const {
        for (const auto &s : scopes)
            if (s == "*" || s == scope) return true;
        return false;
    }

    bool has_all_scopes(const std::vector<std::string> &required) const {
        for (const auto &s : required)
            if (!has_scope(s)) return false;
        return true;
    }

    bool has_any_scope(const std::vector<std::string> &any_of) const {
        for (const auto &s : any_of)
            if (has_scope(s)) return true;
        return false;
    }

    // ---- validity --------------------------------------------------------

    bool is_expired() const {
        if (!expires_at) return false;
        return std::chrono::system_clock::now() > *expires_at;
    }

    bool is_valid() const { return !revoked && !is_expired(); }

    // ---- static helpers --------------------------------------------------

    static std::string hash_token(std::string_view secret) {
        return detail::sha256_hex(secret);
    }

    // Parse "plain_id|plain_secret" into {id_str, secret_str}
    static std::optional<std::pair<std::string, std::string>>
    parse(std::string_view plain) {
        auto sep = plain.find('|');
        if (sep == std::string_view::npos || sep == 0 || sep == plain.size() - 1)
            return std::nullopt;
        return std::make_pair(
            std::string(plain.substr(0, sep)),
            std::string(plain.substr(sep + 1))
        );
    }
};

// ---------------------------------------------------------------------------
// OAuthRefreshToken
// ---------------------------------------------------------------------------
struct OAuthRefreshToken {
    int64_t     id              = 0;
    int64_t     access_token_id = 0;
    std::string token;           // SHA-256 hex of the plain-text refresh token
    bool        revoked         = false;
    std::optional<std::chrono::system_clock::time_point> expires_at;

    bool is_expired() const {
        if (!expires_at) return false;
        return std::chrono::system_clock::now() > *expires_at;
    }

    bool is_valid() const { return !revoked && !is_expired(); }
};

// ---------------------------------------------------------------------------
// OAuthAuthCode — short-lived authorization code
// ---------------------------------------------------------------------------
struct OAuthAuthCode {
    std::string code;             // plain code (for in-memory, stored directly)
    int64_t     client_id  = 0;
    std::string user_id;
    std::string redirect_uri;
    std::vector<std::string> scopes;
    bool        revoked    = false;
    std::chrono::system_clock::time_point expires_at =
        std::chrono::system_clock::now() + std::chrono::minutes{10};

    bool is_expired() const {
        return std::chrono::system_clock::now() > expires_at;
    }
    bool is_valid() const { return !revoked && !is_expired(); }
};

// ---------------------------------------------------------------------------
// TokenResult — what a grant returns
// ---------------------------------------------------------------------------
struct TokenResult {
    OAuthAccessToken access_token;
    std::optional<OAuthRefreshToken> refresh_token;

    std::string plain_access_token;                     // "{id}|{40-char secret}"
    std::optional<std::string> plain_refresh_token;     // "{id}|{40-char secret}"

    std::string token_type   = "Bearer";
    std::string bearer_header() const {
        return "Bearer " + plain_access_token;
    }
};

// ---------------------------------------------------------------------------
// InMemoryTokenRepository — access tokens + refresh tokens + auth codes
// ---------------------------------------------------------------------------
class InMemoryTokenRepository {
public:
    // ---- Access tokens ----------------------------------------------------

    // Save and assign an ID; returns the saved token.
    OAuthAccessToken save_access(OAuthAccessToken tok) {
        if (tok.id == 0) tok.id = next_at_id_++;
        access_tokens_[tok.id] = tok;
        return tok;
    }

    std::optional<OAuthAccessToken> find_access_by_hash(std::string_view hash) const {
        for (const auto &[id, tok] : access_tokens_) {
            if (tok.token == hash) return tok;
        }
        return std::nullopt;
    }

    std::optional<OAuthAccessToken> find_access(int64_t id) const {
        auto it = access_tokens_.find(id);
        if (it == access_tokens_.end()) return std::nullopt;
        return it->second;
    }

    void revoke_access(int64_t id) {
        auto it = access_tokens_.find(id);
        if (it != access_tokens_.end()) it->second.revoked = true;
    }

    // ---- Refresh tokens ---------------------------------------------------

    OAuthRefreshToken save_refresh(OAuthRefreshToken tok) {
        if (tok.id == 0) tok.id = next_rt_id_++;
        refresh_tokens_[tok.id] = tok;
        return tok;
    }

    std::optional<OAuthRefreshToken> find_refresh_by_hash(std::string_view hash) const {
        for (const auto &[id, tok] : refresh_tokens_) {
            if (tok.token == hash) return tok;
        }
        return std::nullopt;
    }

    void revoke_refresh(int64_t id) {
        auto it = refresh_tokens_.find(id);
        if (it != refresh_tokens_.end()) it->second.revoked = true;
    }

    // ---- Auth codes -------------------------------------------------------

    void save_auth_code(OAuthAuthCode code) {
        auth_codes_[code.code] = std::move(code);
    }

    std::optional<OAuthAuthCode> find_auth_code(std::string_view code) const {
        auto it = auth_codes_.find(std::string(code));
        if (it == auth_codes_.end()) return std::nullopt;
        return it->second;
    }

    void revoke_auth_code(std::string_view code) {
        auto it = auth_codes_.find(std::string(code));
        if (it != auth_codes_.end()) it->second.revoked = true;
    }

    const std::map<int64_t, OAuthAccessToken>  &access_tokens()  const { return access_tokens_; }
    const std::map<int64_t, OAuthRefreshToken> &refresh_tokens() const { return refresh_tokens_; }

private:
    std::map<int64_t, OAuthAccessToken>  access_tokens_;
    std::map<int64_t, OAuthRefreshToken> refresh_tokens_;
    std::map<std::string, OAuthAuthCode> auth_codes_;
    int64_t next_at_id_ = 1;
    int64_t next_rt_id_ = 1;
};

} // namespace caramel::passport
