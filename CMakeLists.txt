cmake_minimum_required(VERSION 3.24)
project(caramel_passport VERSION 0.1.0 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Caramel CONFIG REQUIRED)
find_package(OpenSSL REQUIRED)

# Header-only library
add_library(caramel_passport INTERFACE)
target_include_directories(caramel_passport INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_link_libraries(caramel_passport INTERFACE
    Caramel::caramel
    OpenSSL::Crypto
)
add_library(Caramel::passport ALIAS caramel_passport)

# Tests
include(CTest)
if(BUILD_TESTING)
    add_executable(passport_unit tests/passport.cpp)
    target_link_libraries(passport_unit PRIVATE caramel_passport)
    target_compile_options(passport_unit PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME passport_unit COMMAND passport_unit)
endif()

# Install
install(TARGETS caramel_passport EXPORT CaramelPassportTargets)
install(DIRECTORY include/ DESTINATION include)
install(EXPORT CaramelPassportTargets
    NAMESPACE Caramel::
    DESTINATION lib/cmake/CaramelPassport
)
