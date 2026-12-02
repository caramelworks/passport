#pragma once
// caramel/passport/controllers.hpp — Lightweight OAuth2 request handlers

#include <caramel/passport/client.hpp>
#include <caramel/passport/token.hpp>
#include <caramel/passport/grant/auth_code.hpp>
#include <caramel/passport/grant/client_credentials.hpp>
#include <caramel/passport/grant/password.hpp>
#include <caramel/passport/grant/refresh_token.hpp>
#include <caramel/passport/grant/personal_access.hpp>
#include <caramel/http.hpp>

#include <functional>
#include <memory>
#include <stdexcept>
#include <string>

namespace caramel::passport {

// ---------------------------------------------------------------------------
// OAuthController — stateless handler functions for OAuth2 endpoints
// ---------------------------------------------------------------------------
// In a real application these would be registered with the router.
// Here they are plain functions that accept a Request and return a Response.
// The JSON encoding is kept intentionally minimal for portability.
// ---------------------------------------------------------------------------

struct OAuthController {
    std::shared_ptr<InMemoryClientRepository> clients;
    std::shared_ptr<InMemoryTokenRepository>  tokens;

    // POST /oauth/token — unified token endpoint
    // Dispatches to the correct grant type based on "grant_type" body field.
    caramel::Response token_endpoint(const caramel::Request &req,
                                     grant::PasswordVerifier password_verifier = nullptr) {
        std::string grant_type = req.input("grant_type");

        try {
            TokenResult result;

            if (grant_type == "client_credentials") {
                int64_t cid = std::stoll(req.input("client_id", "0"));
                auto client = clients->find(cid);
                if (!client) return error_response(401, "invalid_client");

                if (!client->verify_secret(req.input("client_secret")))
                    return error_response(401, "invalid_client");

                std::vector<std::string> scopes;
                // (scope parsing omitted for brevity)

                grant::ClientCredentialsGrant g(tokens);
                result = g.issue(*client, scopes);

            } else if (grant_type == "password") {
                if (!password_verifier) return error_response(400, "unsupported_grant_type");

                int64_t cid = std::stoll(req.input("client_id", "0"));
                auto client = clients->find(cid);
                if (!client) return error_response(401, "invalid_client");

                grant::PasswordGrant g(tokens, password_verifier);
                result = g.issue(*client, req.input("username"), req.input("password"));

            } else if (grant_type == "refresh_token") {
                grant::RefreshTokenGrant g(tokens);
                result = g.refresh(req.input("refresh_token"));

            } else {
                return error_response(400, "unsupported_grant_type");
            }

            caramel::Response resp;
            resp.status = 200;
            resp.headers["Content-Type"] = "application/json";
            resp.body = R"({"access_token":")" + result.plain_access_token +
                        R"(","token_type":"Bearer")";
            if (result.plain_refresh_token.has_value())
                resp.body += R"(,"refresh_token":")" + *result.plain_refresh_token + "\"";
            resp.body += "}";
            return resp;

        } catch (const std::exception &e) {
            return error_response(400, e.what());
        }
    }

    // POST /oauth/clients — create a client (first-party admin endpoint)
    caramel::Response create_client(const caramel::Request &req) {
        std::string name         = req.input("name");
        std::string redirect_uri = req.input("redirect");
        if (name.empty()) return error_response(422, "name required");

        auto [client, plain_secret] = OAuthClient::make(name, redirect_uri);
        client = clients->save(client);

        caramel::Response resp;
        resp.status = 201;
        resp.headers["Content-Type"] = "application/json";
        resp.body = R"({"id":)" + std::to_string(client.id) +
                    R"(,"name":")" + client.name +
                    R"(","secret":")" + plain_secret + "\"}";
        return resp;
    }

    // DELETE /oauth/tokens/:id — revoke a token
    caramel::Response revoke_token(const caramel::Request &req) {
        std::string id_str = req.param("id");
        if (id_str.empty()) return error_response(400, "id required");
        int64_t id = std::stoll(id_str);
        tokens->revoke_access(id);

        caramel::Response resp;
        resp.status = 204;
        return resp;
    }

private:
    static caramel::Response error_response(int status, std::string error) {
        caramel::Response resp;
        resp.status = status;
        resp.headers["Content-Type"] = "application/json";
        resp.body = R"({"error":")" + std::move(error) + "\"}";
        return resp;
    }
};

} // namespace caramel::passport
