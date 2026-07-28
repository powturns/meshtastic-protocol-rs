#pragma once
#include <cstdint>
#include <cstddef>
class Print {
  public:
    virtual ~Print() = default;
    virtual size_t write(uint8_t) { return 1; }
    virtual size_t write(const uint8_t *, size_t n) { return n; }
    size_t print(const char *) { return 0; }
    size_t println(const char *) { return 0; }
};
