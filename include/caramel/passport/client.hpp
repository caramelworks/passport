#pragma once
// caramel/passport/client.hpp — OAuth2 Client model and in-memory repository

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <cstdint>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace caramel::passport {

// ---------------------------------------------------------------------------
// Crypto helpers shared across passport
// ---------------------------------------------------------------------------
namespace detail {

inline std::string sha256_hex(std::string_view input) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int  digest_len = 0;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_MD_CTX_new failed");

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(ctx, input.data(), input.size()) != 1 ||
        EVP_DigestFinal_ex(ctx, digest, &digest_len) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("SHA-256 digest failed");
    }
    EVP_MD_CTX_free(ctx);

    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(digest_len * 2);
    for (unsigned int i = 0; i < digest_len; ++i) {
        out += hex[(digest[i] >> 4) & 0xF];
        out += hex[digest[i] & 0xF];
    }
    return out;
}

inline std::string random_string(int length) {
    static constexpr std::string_view charset =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    std::vector<unsigned char> buf(static_cast<size_t>(length));
    if (RAND_bytes(buf.data(), length) != 1)
        throw std::runtime_error("RAND_bytes failed");
    std::string result;
    result.reserve(static_cast<size_t>(length));
    for (unsigned char b : buf)
        result += charset[b % charset.size()];
    return result;
}

} // namespace detail

// ---------------------------------------------------------------------------
// OAuthClient — represents an OAuth2 application
// ---------------------------------------------------------------------------
struct OAuthClient {
    int64_t     id              = 0;
    std::string user_id;             // owner's user id (empty for first-party)
    std::string name;
    std::string secret;              // SHA-256 hex of the plain-text secret
    std::string redirect_uri;
    bool        is_confidential = true;  // false = public client (SPA/mobile)
    bool        revoked         = false;

    // Allowed grant types. Empty = all grants allowed.
    std::vector<std::string> grant_types;

    // ---- factory helpers --------------------------------------------------

    // Create a new client, returning {client, plain_secret}.
    // The returned client.secret stores the hash; plain_secret is shown once.
    static std::pair<OAuthClient, std::string>
    make(std::string name, std::string redirect_uri, bool confidential = true) {
        std::string plain  = detail::random_string(40);
        OAuthClient client;
        client.name          = std::move(name);
        client.redirect_uri  = std::move(redirect_uri);
        client.is_confidential = confidential;
        client.secret        = detail::sha256_hex(plain);
        return {client, plain};
    }

    // Verify a plain-text secret against the stored hash.
    bool verify_secret(std::string_view plain) const {
        return detail::sha256_hex(plain) == secret;
    }

    // Returns true if this client supports a given grant type.
    bool supports_grant(std::string_view grant) const {
        if (grant_types.empty()) return true; // all allowed
        for (const auto &g : grant_types)
            if (g == grant) return true;
        return false;
    }
};

// ---------------------------------------------------------------------------
// InMemoryClientRepository
// ---------------------------------------------------------------------------
class InMemoryClientRepository {
public:
    OAuthClient save(OAuthClient client) {
        if (client.id == 0) client.id = next_id_++;
        store_[client.id] = client;
        return client;
    }

    std::optional<OAuthClient> find(int64_t id) const {
        auto it = store_.find(id);
        if (it == store_.end()) return std::nullopt;
        if (it->second.revoked) return std::nullopt;
        return it->second;
    }

    void revoke(int64_t id) {
        auto it = store_.find(id);
        if (it != store_.end()) it->second.revoked = true;
    }

    const std::map<int64_t, OAuthClient> &all() const { return store_; }

private:
    std::map<int64_t, OAuthClient> store_;
    int64_t next_id_ = 1;
};

} // namespace caramel::passport
