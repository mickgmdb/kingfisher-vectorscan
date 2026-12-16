#pragma once
#include <stdexcept>
namespace ue2 {
struct ResourceLimitError : std::length_error {
    ResourceLimitError() : length_error("Resource limit exceeded.") {}
};
}
