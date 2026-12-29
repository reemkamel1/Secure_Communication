
#ifndef RNG_MODULE_H
#define RNG_MODULE_H

#include <Arduino.h>
#include <esp_random.h>

namespace RNGModule {

  bool ready = false;

  // Initialize RNG module
  bool begin() {
    ready = true;
    return true;
  }

  // Generate one 32-bit random number
  uint32_t getRandom32() {

    if (!ready) {
      return 0;
    }

    return esp_random();
  }

  // Generate random bytes
  bool generateBytes(uint8_t* buffer, size_t length) {

    if (!ready || buffer == nullptr || length == 0) {
      return false;
    }

    esp_fill_random(buffer, length);

    return true;
  }

}

#endif
