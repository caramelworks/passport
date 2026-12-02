#pragma once
// caramel/passport/service_provider.hpp — PassportServiceProvider

#include <caramel/passport/client.hpp>
#include <caramel/passport/token.hpp>
#include <caramel/passport/scope.hpp>
#include <caramel/passport/config.hpp>

#include <memory>

namespace caramel::passport {

// ---------------------------------------------------------------------------
// PassportServiceProvider — registers Passport services in the container.
//
// In a real app the framework auto-discovers this via caramel-package.json.
// For header-only usage you can call register_() manually:
//
//   caramel::passport::PassportServiceProvider::register_();
// ---------------------------------------------------------------------------
class PassportServiceProvider {
public:
    // Minimal bootstrap: returns shared repositories that can be injected.
    static std::shared_ptr<InMemoryClientRepository> client_repository() {
        static auto repo = std::make_shared<InMemoryClientRepository>();
        return repo;
    }

    static std::shared_ptr<InMemoryTokenRepository> token_repository() {
        static auto repo = std::make_shared<InMemoryTokenRepository>();
        return repo;
    }

    static ScopeManager &scope_manager() {
        static ScopeManager mgr;
        return mgr;
    }

    // Load default scopes from config.
    static void boot(const PassportConfig &cfg = default_config()) {
        auto &mgr = scope_manager();
        for (const auto &s : cfg.scopes)
            mgr.define(s);
    }

    // No-op name for framework discovery.
    static constexpr const char *name = "PassportServiceProvider";
};

} // namespace caramel::passport
