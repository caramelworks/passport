#pragma once
// caramel/passport/passport.hpp — Umbrella header for Caramel Passport
//
// OAuth2 server for the Caramel C++ web framework — a C++ port of Laravel Passport.
//
// Quick start:
//   #include <caramel/passport/passport.hpp>
//   using namespace caramel::passport;
//   using namespace caramel::passport::grant;

#include <caramel/passport/config.hpp>
#include <caramel/passport/client.hpp>
#include <caramel/passport/token.hpp>
#include <caramel/passport/token_repository.hpp>
#include <caramel/passport/scope.hpp>
#include <caramel/passport/middleware.hpp>
#include <caramel/passport/grant/auth_code.hpp>
#include <caramel/passport/grant/client_credentials.hpp>
#include <caramel/passport/grant/password.hpp>
#include <caramel/passport/grant/refresh_token.hpp>
#include <caramel/passport/grant/personal_access.hpp>
#include <caramel/passport/controllers.hpp>
#include <caramel/passport/service_provider.hpp>
