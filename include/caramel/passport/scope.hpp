#pragma once
// caramel/passport/scope.hpp — Scope definition and validation

#include <algorithm>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace caramel::passport {

// ---------------------------------------------------------------------------
// Scope — a named capability
// ---------------------------------------------------------------------------
struct Scope {
    std::string id;           // machine-readable identifier (e.g. "read")
    std::string description;  // human-readable label
};

// ---------------------------------------------------------------------------
// ScopeManager — register and query scopes
// ---------------------------------------------------------------------------
class ScopeManager {
public:
    // Register a scope.
    void define(std::string id, std::string description = "") {
        scopes_[id] = Scope{id, std::move(description)};
    }

    // Define multiple scopes at once.
    void define_all(std::initializer_list<std::pair<std::string, std::string>> defs) {
        for (auto &[id, desc] : defs)
            define(id, desc);
    }

    // Check whether a scope is registered.
    bool has(std::string_view id) const {
        return scopes_.count(std::string(id)) > 0;
    }

    // Retrieve a scope definition.
    std::optional<Scope> find(std::string_view id) const {
        auto it = scopes_.find(std::string(id));
        if (it == scopes_.end()) return std::nullopt;
        return it->second;
    }

    // Validate that all requested scopes are registered.
    // Returns the list of unknown scope ids (empty = valid).
    std::vector<std::string> validate(const std::vector<std::string> &requested) const {
        std::vector<std::string> unknown;
        for (const auto &s : requested)
            if (!has(s)) unknown.push_back(s);
        return unknown;
    }

    // All registered scopes.
    const std::map<std::string, Scope> &all() const { return scopes_; }

    std::size_t count() const { return scopes_.size(); }

private:
    std::map<std::string, Scope> scopes_;
};

} // namespace caramel::passport
